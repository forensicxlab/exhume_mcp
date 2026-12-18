//! Native storage inspection. Model arguments never contain byte offsets or host paths.
use crate::{
    context::{Context, Source, SourceKind},
    types::{identifier, Execution, OperationData, ToolDefinition},
};
use anyhow::{anyhow, bail, Result};
use exhume_body::{Body, BodySlice};
use exhume_lvm::Lvm2;
use exhume_partitions::{PartitionExtent, Partitions};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use std::io::{self, Read, Seek, SeekFrom};

#[derive(Clone, Debug, Serialize)]
pub(crate) struct PartitionSelection {
    pub id: i64,
    pub offset: u64,
    pub length: u64,
    pub sector_size: u64,
    pub description: String,
}

pub fn definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition::read("storage.partitions", "Inspect validated native partition extents of registered evidence. Partition IDs are source-qualified decimal strings.", json!({"source_id":{"type":"string"}}), &["source_id"]),
        ToolDefinition::read("storage.volumes", "Inspect registered logical storage or LVM metadata within a selected native partition; this does not acquire or modify evidence.", json!({"source_id":{"type":"string"},"partition_id":{"type":"string"}}), &["source_id"]),
    ]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    source_id: String,
    partition_id: Option<String>,
}

pub async fn call(
    ctx: &Context,
    name: &str,
    args: Value,
    execution: &Execution,
) -> Result<OperationData> {
    let args: Args = serde_json::from_value(args)?;
    let source = ctx.source(&args.source_id)?;
    execution.check()?;
    match name {
        "storage.partitions" => {
            if args.partition_id.is_some() {
                bail!("storage.partitions does not accept partition_id");
            }
            let (mut extents, count) = if ctx.index_path(&source).is_ok() {
                let pool = ctx.index_pool(&source).await?;
                let count: i64 =
                    sqlx::query_scalar("SELECT COUNT(*) FROM partitions WHERE evidence_id=?")
                        .bind(source.evidence_id)
                        .fetch_one(&pool)
                        .await?;
                let rows=sqlx::query("SELECT id,first_byte_addr,size_bytes,sector_size FROM partitions WHERE evidence_id=? ORDER BY id LIMIT ?").bind(source.evidence_id).bind(i64::try_from(ctx.limits.max_rows+1)?).fetch_all(&pool).await?;
                let extents = rows
                    .into_iter()
                    .map(|row| {
                        Ok(PartitionSelection {
                            id: row.try_get("id")?,
                            offset: u64::try_from(row.try_get::<i64, _>("first_byte_addr")?)?,
                            length: u64::try_from(row.try_get::<i64, _>("size_bytes")?)?,
                            sector_size: u64::try_from(row.try_get::<i64, _>("sector_size")?)?,
                            description: "Validated indexed partition mapping".into(),
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                (extents, usize::try_from(count)?)
            } else {
                let source_for_worker = source.clone();
                let extents =
                    tokio::task::spawn_blocking(move || discover_extents(&source_for_worker))
                        .await??;
                let count = extents.len();
                (extents, count)
            };
            if !matches!(source.kind, SourceKind::Folder) {
                let source_for_worker = source.clone();
                let logical_size = tokio::task::spawn_blocking(move || -> Result<u64> {
                    Ok(open_body(&source_for_worker)?.get_image_size())
                })
                .await??;
                for extent in &extents {
                    if extent.sector_size == 0
                        || extent.length == 0
                        || extent
                            .offset
                            .checked_add(extent.length)
                            .is_none_or(|end| end > logical_size)
                    {
                        bail!(
                            "Indexed partition extent exceeds the registered logical source image"
                        );
                    }
                }
            }
            extents.truncate(ctx.limits.max_rows);
            let rows: Vec<_> = extents
                .into_iter()
                .map(|p| partition_json(&source.id, &p))
                .collect();
            execution.check()?;
            source.validate()?;
            let mut out = OperationData::new(json!({"partitions":rows,"total":count,"identity":"partition IDs are scoped to this source and current native partition layout"})).source(source.id.clone());
            out.truncated = count > ctx.limits.max_rows;
            Ok(out)
        }
        "storage.volumes" => {
            let partition_id =
                identifier(args.partition_id.as_deref().unwrap_or("1"), "partition_id")?;
            if matches!(source.kind, SourceKind::Folder) {
                crate::files::selected_extent(ctx, &source, partition_id).await?;
                return Ok(OperationData::new(json!({"volumes":[{"source_id":source.id,"partition_id":partition_id.to_string(),"kind":"folder","name":source.name}]})).source(source.id.clone()));
            }
            let extent = crate::files::selected_extent(ctx, &source, partition_id).await?;
            let source_for_worker = source.clone();
            let max_rows = ctx.limits.max_rows;
            let metadata_read_budget = u64::try_from(ctx.limits.max_read_bytes)?;
            let data = tokio::task::spawn_blocking(move || -> Result<Option<Value>> {
                let body = open_body(&source_for_worker)?;
                let mut slice = BodySlice::new(&body, extent.offset, extent.length)?;
                if extent.length<520 {return Ok(None);}
                slice.seek(SeekFrom::Start(512))?;
                let mut signature=[0u8;8];
                slice.read_exact(&mut signature)?;
                if &signature!=b"LABELONE" {return Ok(None);}
                let mut bounded=BudgetReader {inner:slice,remaining:metadata_read_budget};
                let lvm = Lvm2::open(&mut bounded).map_err(|e| anyhow!("The selected partition is not readable LVM metadata within the host byte limit: {e}"))?;
                let mut volumes = Vec::new();
                let mut truncated = false;
                for lv in lvm.lvs() {
                    if volumes.len() >= max_rows { truncated = true; break; }
                    let mut end = 0u64;
                    for segment in lv.raw_metadata().segments.0.values() {
                        end = end.max(segment.start_extent.checked_add(segment.extent_count).ok_or_else(|| anyhow!("LVM extent overflow"))?);
                    }
                    let bytes = end.checked_mul(lvm.extent_size()).ok_or_else(|| anyhow!("LVM size overflow"))?;
                    volumes.push(json!({"id":lv.id(),"name":lv.name(),"size_bytes":bytes.to_string(),"segment_count":lv.raw_metadata().segment_count}));
                }
                Ok(Some(json!({"source_id":source_for_worker.id,"partition_id":partition_id.to_string(),"kind":"lvm2","physical_volume_id":lvm.pv_id(),"volume_group":{"id":lvm.vg_id(),"name":lvm.vg_name()},"volumes":volumes,"truncated":truncated})))
            }).await??;
            execution.check()?;
            source.validate()?;
            let data = match data {
                Some(data) => data,
                None => {
                    json!({"source_id":source.id,"partition_id":partition_id.to_string(),"kind":"filesystem","volume":crate::files::filesystem_metadata(ctx,&source,partition_id).await?})
                }
            };
            let mut out = OperationData::new(data).source(source.id.clone());
            out.truncated = out.data["truncated"] == true;
            Ok(out)
        }
        _ => bail!("Unknown storage operation"),
    }
}

/// A native parser may seek between metadata regions but may not turn a declared
/// length into an unbounded allocation/read. Exhaustion is an error, not EOF.
struct BudgetReader<R> {
    inner: R,
    remaining: u64,
}
impl<R: Read> Read for BudgetReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            return Err(io::Error::other("Native metadata read budget exceeded"));
        }
        let length = buf
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let read = self.inner.read(&mut buf[..length])?;
        self.remaining -= read as u64;
        Ok(read)
    }
}
impl<R: Seek> Seek for BudgetReader<R> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        self.inner.seek(from)
    }
}

pub(crate) fn partition_json(source_id: &str, p: &PartitionSelection) -> Value {
    json!({"source_id":source_id,"partition_id":p.id.to_string(),"offset_bytes":p.offset.to_string(),"size_bytes":p.length.to_string(),"sector_size":p.sector_size,"description":p.description})
}

pub(crate) fn open_body(source: &Source) -> Result<Body> {
    source.validate()?;
    Body::open(
        source.path.to_string_lossy().to_string(),
        &source.format,
        &source.body_options,
    )
    .map_err(|e| anyhow!("Cannot open registered evidence: {e}"))
}

/// Native extents use stable source-local ordinal IDs. Existing index partition
/// mappings take precedence in file operations when a canonical index is selected.
pub(crate) fn discover_extents(source: &Source) -> Result<Vec<PartitionSelection>> {
    source.validate()?;
    if matches!(source.kind, SourceKind::Folder) {
        return Ok(vec![PartitionSelection {
            id: 1,
            offset: 0,
            length: 0,
            sector_size: 512,
            description: "Registered folder evidence".into(),
        }]);
    }
    let mut body = open_body(source)?;
    let sector_size = u64::from(body.get_sector_size());
    let image_size = body.get_image_size();
    if matches!(source.kind, SourceKind::Logical) {
        return Ok(vec![PartitionSelection {
            id: 1,
            offset: 0,
            length: image_size,
            sector_size,
            description: "Registered logical image".into(),
        }]);
    }
    let partitions =
        Partitions::inspect(&mut body).map_err(|e| anyhow!("Cannot inspect partitions: {e}"))?;
    let mut extents: Vec<(u64, u64, String)> = Vec::new();
    if let Some(gpt) = &partitions.gpt {
        for entry in &gpt.partition_entries {
            if entry.partition_type_guid.iter().all(|v| *v == 0) {
                continue;
            }
            let extent = PartitionExtent::from_gpt_entry(entry, sector_size, image_size)?;
            extents.push((
                extent.start_bytes,
                extent.length_bytes,
                extent.partition_name.unwrap_or(extent.partition_type),
            ));
        }
    } else {
        let tables = partitions.mbr.iter().chain(partitions.ebr.iter().flatten());
        for table in tables {
            for entry in &table.partition_table {
                if entry.partition_type == 0
                    || matches!(entry.partition_type, 0x05 | 0x0f | 0x85)
                    || entry.size_sectors == 0
                {
                    continue;
                }
                let offset = u64::try_from(entry.first_byte_addr)?;
                let size = u64::from(entry.size_sectors)
                    .checked_mul(sector_size)
                    .ok_or_else(|| anyhow!("Partition size overflow"))?;
                let end = offset
                    .checked_add(size)
                    .ok_or_else(|| anyhow!("Partition extent overflow"))?;
                if end > image_size {
                    bail!("Partition extends outside registered evidence");
                }
                extents.push((offset, size, entry.partition_type_description().to_string()));
            }
        }
    }
    extents.sort_by_key(|e| (e.0, e.1));
    // Distinct table entries remain distinct even when their extents overlap or
    // match exactly. Collapsing them would erase evidence of the native layout.
    extents
        .into_iter()
        .enumerate()
        .map(|(i, (offset, length, description))| {
            Ok(PartitionSelection {
                id: i64::try_from(i + 1)?,
                offset,
                length,
                sector_size,
                description,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn declared_metadata_read_cannot_exceed_budget_or_reset_it_with_seek() {
        let mut reader = BudgetReader {
            inner: Cursor::new(vec![b'a'; 1024 * 1024]),
            remaining: 4096,
        };
        let mut text = String::new();
        let error = reader
            .by_ref()
            .take(u64::MAX)
            .read_to_string(&mut text)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(text.len(), 4096);
        reader.seek(SeekFrom::Start(0)).unwrap();
        assert!(reader.read(&mut [0u8; 1]).is_err());
    }
}
