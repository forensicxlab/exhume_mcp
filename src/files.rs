//! Bounded source-qualified filesystem operations and verified derived exports.
use crate::{
    context::{Context, Source, SourceKind},
    storage::{self, PartitionSelection},
    types::{filesystem_identifier, identifier, Execution, FileRef, OperationData, ToolDefinition},
};
use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use exhume_filesystem::{
    detected_fs::{detect_filesystem, DetectedFile, DetectedFs, ImageStream, KeyMaterial},
    filesystem::{DirectoryCommon, FileCommon},
    folder_impl::FolderFS,
    FileKind, Filesystem,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::io::{Read, Seek, SeekFrom};

const MAX_DIRECTORY_ENTRIES: usize = 8192;
const READ_CHUNK: usize = 64 * 1024;

pub(crate) struct FileBytes {
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub path: String,
    pub name: String,
}

pub fn definitions() -> Vec<ToolDefinition> {
    let source = json!({"type":"string"});
    let partition = json!({"type":"string","description":"Source-local partition ID; default 1."});
    let file = json!({"type":"string","description":"Exact filesystem identifier as an unsigned decimal string."});
    let path = json!({"type":"string","description":"Evidence-relative virtual path, using / separators. Never a host path."});
    vec![
        ToolDefinition::read("files.list", "List a bounded page of a selected source directory. Unknown, unsupported and oversized directories return explicit errors, never empty success.", json!({"source_id":source,"partition_id":partition,"file_id":file,"path":path,"limit":{"type":"integer","minimum":1},"cursor":{"type":"string"}}), &["source_id"]),
        ToolDefinition::read("files.stat", "Inspect metadata and exact source-qualified identity of one file or directory; does not follow a final symlink.", json!({"source_id":source,"partition_id":partition,"file_id":file,"path":path}), &["source_id"]),
        ToolDefinition::read("files.read", "Read a bounded byte range from a selected regular file. Returns a range digest; a source digest is returned only when the complete file was read.", json!({"source_id":source,"partition_id":partition,"file_id":file,"path":path,"offset":{"type":"string","description":"Unsigned decimal byte offset; default 0."},"length":{"type":"integer","minimum":1},"encoding":{"enum":["base64","utf8"]}}), &["source_id"]),
        ToolDefinition::read("files.hash", "Compute SHA-256 over every byte of one regular evidence file within the host file-size limit; never reports a prefix hash as a full-file hash.", json!({"source_id":source,"partition_id":partition,"file_id":file,"path":path}), &["source_id"]).job(false),
        ToolDefinition::read("files.export", "Export a verified selected file to a new case-owned derived asset. Original evidence and supplied indexes are never overwritten.", json!({"source_id":source,"partition_id":partition,"file_id":file,"path":path}), &["source_id"]).job(true),
    ]
}

fn one() -> String {
    "1".into()
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectArgs {
    source_id: String,
    #[serde(default = "one")]
    partition_id: String,
    file_id: Option<String>,
    path: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListArgs {
    source_id: String,
    #[serde(default = "one")]
    partition_id: String,
    file_id: Option<String>,
    path: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadArgs {
    source_id: String,
    #[serde(default = "one")]
    partition_id: String,
    file_id: Option<String>,
    path: Option<String>,
    offset: Option<String>,
    length: Option<usize>,
    encoding: Option<Encoding>,
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Encoding {
    Base64,
    Utf8,
}

#[derive(Clone)]
struct Location {
    extent: PartitionSelection,
    key_material: Option<Vec<u8>>,
}

pub async fn call(
    ctx: &Context,
    name: &str,
    args: Value,
    execution: &Execution,
) -> Result<OperationData> {
    execution.check()?;
    match name {
        "files.list" => list(ctx, serde_json::from_value(args)?, execution).await,
        "files.read" => read(ctx, serde_json::from_value(args)?, execution).await,
        "files.stat" | "files.hash" | "files.export" => {
            let args: SelectArgs = serde_json::from_value(args)?;
            let reference = select(
                ctx,
                &args.source_id,
                &args.partition_id,
                args.file_id.as_deref(),
                args.path.as_deref(),
                execution,
            )
            .await?;
            if name == "files.stat" {
                return stat(ctx, &reference, execution).await;
            }
            if name == "files.hash" {
                let result = read_selected(
                    ctx,
                    &reference,
                    ReadPlan::Whole {
                        collect: false,
                        maximum: ctx.limits.max_file_bytes,
                    },
                    execution,
                )
                .await?;
                return Ok(OperationData::new(json!({"reference":reference,"path":result.path,"size_bytes":result.size.to_string(),"sha256":result.sha256,"algorithm":"sha256","complete_file":true})).source(reference.source_id));
            }
            let max = usize::try_from(ctx.limits.max_file_bytes)?;
            let bytes = read_file(ctx, &reference, max, execution).await?;
            execution.check()?;
            let asset = ctx
                .register_asset(
                    &reference.source_id,
                    &bytes.name,
                    "application/octet-stream",
                    bytes.bytes,
                )
                .await?;
            Ok(OperationData::new(json!({"reference":reference,"path":bytes.path,"source_sha256":bytes.sha256,"asset":asset})).source(reference.source_id))
        }
        _ => bail!("Unknown file operation"),
    }
}

/// Resolve a virtual path using the selected native filesystem, without an index.
pub(crate) async fn resolve_path(
    ctx: &Context,
    source_id: &str,
    partition_id: &str,
    path: &str,
    execution: &Execution,
) -> Result<FileRef> {
    let source = ctx.source(source_id)?;
    let partition = identifier(partition_id, "partition_id")?;
    let path = normalize_path(path)?;
    let location = location(ctx, &source, partition).await?;
    let source_for_worker = source.clone();
    let worker_path = path.clone();
    let cancellation = execution.cancellation.clone();
    let file_id = tokio::task::spawn_blocking(move || -> Result<u64> {
        check_cancelled(&cancellation)?;
        let mut fs = open_filesystem(&source_for_worker, &location)?;
        let file = resolve_native(&mut fs, &worker_path, None)?;
        source_for_worker.validate()?;
        Ok(fs.file_identifier(&file))
    })
    .await??;
    execution.check()?;
    let reference = FileRef {
        source_id: source.id.clone(),
        partition_id: partition.to_string(),
        file_id: file_id.to_string(),
    };
    ctx.remember_file(&reference, &path).await?;
    Ok(reference)
}

async fn select(
    ctx: &Context,
    source_id: &str,
    partition_id: &str,
    file_id: Option<&str>,
    path: Option<&str>,
    execution: &Execution,
) -> Result<FileRef> {
    let partition = identifier(partition_id, "partition_id")?;
    if let Some(path) = path {
        let reference =
            resolve_path(ctx, source_id, &partition.to_string(), path, execution).await?;
        if let Some(expected) = file_id {
            if filesystem_identifier(expected)? != filesystem_identifier(&reference.file_id)? {
                bail!("Supplied path and file_id refer to different source files");
            }
        }
        return Ok(reference);
    }
    if let Some(file_id) = file_id {
        filesystem_identifier(file_id)?;
        return Ok(FileRef {
            source_id: source_id.into(),
            partition_id: partition.to_string(),
            file_id: file_id.into(),
        });
    }
    resolve_path(ctx, source_id, &partition.to_string(), "/", execution).await
}

pub(crate) async fn selected_extent(
    ctx: &Context,
    source: &Source,
    partition_id: i64,
) -> Result<PartitionSelection> {
    Ok(location(ctx, source, partition_id).await?.extent)
}

pub(crate) async fn filesystem_metadata(
    ctx: &Context,
    source: &Source,
    partition_id: i64,
) -> Result<Value> {
    let location = location(ctx, source, partition_id).await?;
    let source = ctx.source(&source.id)?;
    tokio::task::spawn_blocking(move || {
        let fs=open_filesystem(&source,&location)?;
        let metadata=fs.get_metadata().map_err(|e|anyhow!("Cannot inspect selected filesystem metadata: {e}"))?;
        source.validate()?;
        Ok(json!({"filesystem_type":fs.filesystem_type(),"source_view":fs.source_view(),"metadata":metadata}))
    }).await?
}

async fn location(ctx: &Context, source: &Source, partition_id: i64) -> Result<Location> {
    source.validate()?;
    if ctx.index_path(source).is_ok() {
        let pool = ctx.index_pool(source).await?;
        let row = sqlx::query("SELECT evidence_id,first_byte_addr,size_bytes,sector_size,fvek FROM partitions WHERE id=? AND evidence_id=?").bind(partition_id).bind(source.evidence_id).fetch_optional(&pool).await?.context("Partition is absent from the selected source index")?;
        let offset = u64::try_from(row.try_get::<i64, _>("first_byte_addr")?)
            .context("Invalid negative partition offset")?;
        let length = u64::try_from(row.try_get::<i64, _>("size_bytes")?)
            .context("Invalid negative partition size")?;
        let sector_size =
            u64::try_from(row.try_get::<i64, _>("sector_size")?).context("Invalid sector size")?;
        if sector_size == 0 {
            bail!("Invalid zero sector size");
        }
        let key = row
            .try_get::<Option<String>, _>("fvek")?
            .map(|v| hex::decode(v).map_err(|_| anyhow!("Invalid saved partition key material")))
            .transpose()?;
        return Ok(Location {
            extent: PartitionSelection {
                id: partition_id,
                offset,
                length,
                sector_size,
                description: "Validated indexed partition".into(),
            },
            key_material: key,
        });
    }
    let source_id = source.id.clone();
    let registered = ctx.source(&source_id)?;
    let extents =
        tokio::task::spawn_blocking(move || storage::discover_extents(&registered)).await??;
    let extent = extents
        .into_iter()
        .find(|p| p.id == partition_id)
        .context("Partition is absent from registered evidence")?;
    Ok(Location {
        extent,
        key_material: None,
    })
}

fn open_filesystem(source: &Source, location: &Location) -> Result<DetectedFs<ImageStream>> {
    source.validate()?;
    if matches!(source.kind, SourceKind::Folder) {
        return Ok(DetectedFs::Folder(FolderFS::new(source.path.clone())));
    }
    let body = storage::open_body(source)?;
    let end = location
        .extent
        .offset
        .checked_add(location.extent.length)
        .context("Partition extent overflow")?;
    if location.extent.length == 0 || end > body.get_image_size() {
        bail!("Selected partition is outside the registered logical image");
    }
    let keys = location.key_material.as_ref().map(|key| KeyMaterial {
        bitlocker_fvek: Some(key.clone()),
    });
    detect_filesystem(&body, location.extent.offset, location.extent.length, keys)
        .map_err(|e| anyhow!("Cannot open selected filesystem: {e}"))
}

fn resolve_native(
    fs: &mut DetectedFs<ImageStream>,
    path: &str,
    file_id: Option<u64>,
) -> Result<DetectedFile> {
    let native_path = if fs.path_separator() == "/" {
        path.to_string()
    } else {
        path.replace('/', &fs.path_separator())
    };
    let file = fs
        .get_file_by_path(&native_path, file_id.unwrap_or(0))
        .map_err(|e| anyhow!("Cannot resolve selected evidence path: {e}"))?;
    if let Some(expected) = file_id {
        if fs.file_identifier(&file) != expected {
            bail!("Selected file identifier changed");
        }
    }
    Ok(file)
}

async fn known_path(ctx: &Context, source: &Source, reference: &FileRef) -> Result<String> {
    if let Some(path) = ctx.remembered_file_path(reference).await? {
        return normalize_path(&path);
    }
    if ctx.index_path(source).is_err() {
        bail!(
            "Unknown file reference; resolve it with files.list or an evidence-relative path first"
        );
    }
    let pool = ctx.index_pool(source).await?;
    let file_identifier = filesystem_identifier(&reference.file_id)?;
    let partition = identifier(&reference.partition_id, "partition_id")?;
    let rows:Vec<String>=sqlx::query_scalar("SELECT absolute_path FROM system_files WHERE evidence_id=? AND partition_id=? AND identifier=? ORDER BY absolute_path LIMIT 2")
        .bind(source.evidence_id).bind(partition).bind(file_identifier as i64).fetch_all(&pool).await?;
    if rows.len() != 1 {
        bail!("File reference is absent or ambiguous in the selected partition; select an explicit path");
    }
    let path = normalize_path(&rows[0].replace('\\', "/"))?;
    ctx.remember_file(reference, &path).await?;
    Ok(path)
}

fn normalize_path(path: &str) -> Result<String> {
    if path.len() > 8192 || path.contains(['\0', '\\']) || path.starts_with("//") {
        bail!("Expected a bounded evidence-relative path using / separators");
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        if part == ".." || part == "." {
            bail!("Path traversal is not permitted");
        }
        if !part.is_empty() {
            parts.push(part);
        }
    }
    Ok(format!("/{}", parts.join("/")))
}

async fn stat(ctx: &Context, reference: &FileRef, execution: &Execution) -> Result<OperationData> {
    let source = ctx.source(&reference.source_id)?;
    let partition = identifier(&reference.partition_id, "partition_id")?;
    let id = filesystem_identifier(&reference.file_id)?;
    let path = known_path(ctx, &source, reference).await?;
    let location = location(ctx, &source, partition).await?;
    let source_for_worker = source.clone();
    let selected = reference.clone();
    let cancellation = execution.cancellation.clone();
    let data = tokio::task::spawn_blocking(move || -> Result<Value> {
        check_cancelled(&cancellation)?;
        let mut fs = open_filesystem(&source_for_worker, &location)?;
        let file = resolve_native(&mut fs, &path, Some(id))?;
        let data = file_json(&fs, &file, &selected, &path);
        source_for_worker.validate()?;
        Ok(data)
    })
    .await??;
    execution.check()?;
    Ok(OperationData::new(data).source(source.id.clone()))
}

async fn list(ctx: &Context, args: ListArgs, execution: &Execution) -> Result<OperationData> {
    let limit = args.limit.unwrap_or(ctx.limits.max_rows);
    if limit == 0 || limit > ctx.limits.max_rows {
        bail!("Directory page limit exceeds the host limit");
    }
    let cursor = args.cursor.as_deref().map(parse_cursor).transpose()?;
    let offset = cursor.as_ref().map(|(_, offset)| *offset).unwrap_or(0);
    let reference = select(
        ctx,
        &args.source_id,
        &args.partition_id,
        args.file_id.as_deref(),
        args.path.as_deref(),
        execution,
    )
    .await?;
    let source = ctx.source(&reference.source_id)?;
    let partition = identifier(&reference.partition_id, "partition_id")?;
    let id = filesystem_identifier(&reference.file_id)?;
    let path = known_path(ctx, &source, &reference).await?;
    let location = location(ctx, &source, partition).await?;
    let source_for_worker = source.clone();
    let cancellation = execution.cancellation.clone();
    let reference_for_worker = reference.clone();
    let (entries,mappings,total,binding)=tokio::task::spawn_blocking(move || -> Result<_> {
        check_cancelled(&cancellation)?;
        let mut fs=open_filesystem(&source_for_worker,&location)?;
        let parent=resolve_native(&mut fs,&path,Some(id))?;
        if parent.entry_kind()!=FileKind::Directory {bail!("Selected file is not a directory");}
        let mut entries=fs.list_dir_limited(&parent,MAX_DIRECTORY_ENTRIES).map_err(|e|anyhow!("Directory exceeds the bounded native listing or cannot be read; use an indexed query for a larger inventory: {e}"))?;
        entries.sort_by(|a,b|a.name().cmp(b.name()).then(a.file_id().cmp(&b.file_id())));
        let mut digest=Sha256::new();
        digest.update(source_for_worker.fingerprint());
        digest.update(serde_json::to_vec(&reference_for_worker)?);
        digest.update(path.as_bytes());
        for entry in &entries {
            digest.update(entry.name().len().to_le_bytes());
            digest.update(entry.name().as_bytes());
            digest.update(entry.file_id().to_le_bytes());
        }
        let binding=hex::encode(digest.finalize());
        if cursor.as_ref().is_some_and(|(expected,_)|expected!=&binding) {bail!("Directory cursor belongs to a different or changed source listing");}
        let total=entries.len();
        if offset>total {bail!("Directory cursor is outside this listing");}
        let mut output=Vec::new();
        let mut mappings=Vec::new();
        for entry in entries.into_iter().skip(offset).take(limit) {
            check_cancelled(&cancellation)?;
            if matches!(entry.name(),"."|"..") {continue;}
            if entry.name().contains(['/', '\\', '\0']) {bail!("Invalid directory entry name");}
            let file=fs.resolve_child(&parent,&entry).map_err(|e|anyhow!("Cannot resolve directory entry: {e}"))?;
            let child_path=format!("{}/{}",path.trim_end_matches('/'),entry.name());
            let child_ref=FileRef {source_id:reference_for_worker.source_id.clone(),partition_id:reference_for_worker.partition_id.clone(),file_id:fs.entry_identifier(&parent,&entry).to_string()};
            output.push(file_json(&fs,&file,&child_ref,&child_path));
            mappings.push((child_ref,child_path));
        }
        source_for_worker.validate()?;
        Ok((output,mappings,total,binding))
    }).await??;
    execution.check()?;
    for (selected, path) in mappings {
        ctx.remember_file(&selected, &path).await?;
    }
    let mut out=OperationData::new(json!({"directory":reference,"entries":entries,"total_entries":total,"native_listing_limit":MAX_DIRECTORY_ENTRIES,"listing_revision":binding})).source(source.id.clone());
    if offset.saturating_add(limit) < total {
        out.truncated = true;
        out.next_cursor = Some(format!("directory:{binding}:{}", offset + limit));
    }
    Ok(out)
}

fn parse_cursor(cursor: &str) -> Result<(String, usize)> {
    let (binding, offset) = cursor
        .strip_prefix("directory:")
        .and_then(|value| value.split_once(':'))
        .context("Invalid directory cursor")?;
    if binding.len() != 64 || !binding.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("Invalid directory cursor binding");
    }
    let offset: usize = offset.parse().context("Invalid directory cursor")?;
    if offset > MAX_DIRECTORY_ENTRIES {
        bail!("Directory cursor exceeds the native listing bound");
    }
    Ok((binding.to_string(), offset))
}

fn file_json(
    fs: &DetectedFs<ImageStream>,
    file: &DetectedFile,
    reference: &FileRef,
    path: &str,
) -> Value {
    let record = fs.record_to_file(file, fs.file_identifier(file), path);
    let identity = fs.file_identity(file);
    json!({"reference":reference,"path":path,"name":record.name,"kind":file.entry_kind(),"size_bytes":file.size().to_string(),"filesystem":fs.filesystem_type(),"source_view":fs.source_view(),"identity":{"namespace":identity.namespace.to_string(),"identifier":identity.identifier.to_string(),"generation":identity.generation.to_string()},"created":record.created,"modified":record.modified,"accessed":record.accessed,"permissions":record.permissions,"owner":record.owner,"group":record.group})
}

enum ReadPlan {
    Range { offset: u64, length: usize },
    Whole { collect: bool, maximum: u64 },
}
struct ReadResult {
    bytes: Vec<u8>,
    sha256: String,
    path: String,
    name: String,
    size: u64,
    offset: u64,
    complete: bool,
}

async fn read(ctx: &Context, args: ReadArgs, execution: &Execution) -> Result<OperationData> {
    let length = args.length.unwrap_or(ctx.limits.max_read_bytes);
    if length == 0 || length > ctx.limits.max_read_bytes {
        bail!("Read length exceeds the host limit");
    }
    let offset = args
        .offset
        .as_deref()
        .map(filesystem_identifier)
        .transpose()?
        .unwrap_or(0);
    let reference = select(
        ctx,
        &args.source_id,
        &args.partition_id,
        args.file_id.as_deref(),
        args.path.as_deref(),
        execution,
    )
    .await?;
    let read = read_selected(
        ctx,
        &reference,
        ReadPlan::Range { offset, length },
        execution,
    )
    .await?;
    let content = match args.encoding.unwrap_or(Encoding::Base64) {
        Encoding::Base64 => json!({"encoding":"base64","text":STANDARD.encode(&read.bytes)}),
        Encoding::Utf8 => {
            json!({"encoding":"utf8","text":std::str::from_utf8(&read.bytes).context("Selected range is not UTF-8; request base64 for arbitrary bytes")?})
        }
    };
    Ok(OperationData::new(json!({"reference":reference,"path":read.path,"size_bytes":read.size.to_string(),"offset":read.offset.to_string(),"bytes_read":read.bytes.len(),"content":content,"range_sha256":read.sha256,"source_sha256":if read.complete{Some(read.sha256.as_str())}else{None},"complete_file":read.complete})).source(reference.source_id))
}

/// Read and hash one complete, verified regular source file for native decoders.
pub(crate) async fn read_file(
    ctx: &Context,
    reference: &FileRef,
    max_bytes: usize,
    execution: &Execution,
) -> Result<FileBytes> {
    let maximum = u64::try_from(max_bytes)?.min(ctx.limits.max_file_bytes);
    let data = read_selected(
        ctx,
        reference,
        ReadPlan::Whole {
            collect: true,
            maximum,
        },
        execution,
    )
    .await?;
    Ok(FileBytes {
        bytes: data.bytes,
        sha256: data.sha256,
        path: data.path,
        name: data.name,
    })
}

async fn read_selected(
    ctx: &Context,
    reference: &FileRef,
    plan: ReadPlan,
    execution: &Execution,
) -> Result<ReadResult> {
    execution.check()?;
    let source = ctx.source(&reference.source_id)?;
    let partition = identifier(&reference.partition_id, "partition_id")?;
    let id = filesystem_identifier(&reference.file_id)?;
    let path = known_path(ctx, &source, reference).await?;
    let location = location(ctx, &source, partition).await?;
    let source_for_worker = source.clone();
    let cancellation = execution.cancellation.clone();
    let progress = execution.progress.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<ReadResult> {
        check_cancelled(&cancellation)?;
        let mut fs = open_filesystem(&source_for_worker, &location)?;
        let file = resolve_native(&mut fs, &path, Some(id))?;
        if file.entry_kind() != FileKind::Regular {
            bail!("Only regular evidence files can be read, hashed or exported");
        }
        let size = file.size();
        let original_identity = fs.file_identity(&file);
        let (offset, length, collect) = match plan {
            ReadPlan::Range { offset, length } => {
                if offset > size {
                    bail!("Read offset exceeds file size");
                }
                (offset, (size - offset).min(u64::try_from(length)?), true)
            }
            ReadPlan::Whole { collect, maximum } => {
                if size > maximum {
                    bail!("Selected file exceeds the host complete-file byte limit");
                }
                (0, size, collect)
            }
        };
        let mut bytes = Vec::new();
        if collect {
            bytes
                .try_reserve(usize::try_from(length)?)
                .context("Cannot allocate bounded file output")?;
        }
        let mut hash = Sha256::new();
        let mut read = 0u64;
        // FolderFS supplies a no-follow, identity-checked handle. Reuse it for
        // the bounded scan rather than reopening the host file for each chunk.
        let mut folder_handle = match (&fs, &file) {
            (DetectedFs::Folder(folder), DetectedFile::Folder(selected)) => Some(
                folder
                    .open_verified_regular(selected)
                    .map_err(|e| anyhow!("Cannot open selected regular evidence: {e}"))?,
            ),
            _ => None,
        };
        let folder_modified = if let Some(handle) = &mut folder_handle {
            let metadata = handle.metadata()?;
            if metadata.len() != size {
                bail!("Evidence file size changed before read");
            }
            handle.seek(SeekFrom::Start(offset))?;
            Some(metadata.modified()?)
        } else {
            None
        };
        while read < length {
            check_cancelled(&cancellation)?;
            let next = usize::try_from((length - read).min(READ_CHUNK as u64))?;
            let chunk = if let Some(handle) = &mut folder_handle {
                let mut chunk = vec![0u8; next];
                handle
                    .read_exact(&mut chunk)
                    .context("Selected evidence produced a short read")?;
                chunk
            } else {
                fs.read_file_slice(
                    &file,
                    offset.checked_add(read).context("Read offset overflow")?,
                    next,
                )
                .map_err(|e| anyhow!("Cannot read selected evidence bytes: {e}"))?
            };
            if chunk.len() != next {
                bail!("Evidence file produced a short read; no complete digest is claimed");
            }
            hash.update(&chunk);
            if collect {
                bytes.extend_from_slice(&chunk);
            }
            read = read
                .checked_add(u64::try_from(chunk.len())?)
                .context("Read size overflow")?;
            if let Some(sender) = &progress {
                let _ = sender.try_send(crate::types::Progress {
                    phase: "reading evidence".into(),
                    current: read,
                    total: Some(length),
                });
            }
        }
        if let Some(handle) = &folder_handle {
            let after = handle.metadata()?;
            if after.len() != size || Some(after.modified()?) != folder_modified {
                bail!("Evidence file changed during the read; no stable source digest is claimed");
            }
        }
        let after = resolve_native(&mut fs, &path, Some(id))?;
        if after.size() != size
            || after.entry_kind() != FileKind::Regular
            || fs.file_identity(&after) != original_identity
        {
            bail!("Evidence file identity changed during the read");
        }
        source_for_worker.validate()?;
        check_cancelled(&cancellation)?;
        let name = path
            .rsplit('/')
            .find(|s| !s.is_empty())
            .unwrap_or("evidence.bin")
            .to_string();
        Ok(ReadResult {
            bytes,
            sha256: hex::encode(hash.finalize()),
            path,
            name,
            size,
            offset,
            complete: offset == 0 && length == size,
        })
    })
    .await??;
    execution.check()?;
    Ok(result)
}

fn check_cancelled(token: &tokio_util::sync::CancellationToken) -> Result<()> {
    if token.is_cancelled() {
        bail!("Operation cancelled");
    }
    Ok(())
}
