//! Host-selected sources and confined derived storage, independent of MCP.
use crate::types::{FileRef, OperationData};
use anyhow::{bail, Context as _, Result};
use exhume_body::BodyOpenOptions;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
    Row, SqlitePool,
};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, UNIX_EPOCH},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Disk,
    Logical,
    #[default]
    Folder,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub path: PathBuf,
    #[serde(default)]
    pub kind: SourceKind,
    #[serde(default)]
    pub index_path: Option<PathBuf>,
    #[serde(default = "one")]
    pub evidence_id: String,
    #[serde(default = "auto")]
    pub format: String,
    #[serde(default)]
    pub origin_group: Option<String>,
}
fn one() -> String {
    "1".into()
}
fn auto() -> String {
    "auto".into()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_rows: usize,
    pub max_read_bytes: usize,
    pub max_file_bytes: u64,
    pub max_result_bytes: usize,
    pub max_job_secs: u64,
    pub max_jobs: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_rows: 200,
            max_read_bytes: 262_144,
            max_file_bytes: 20 * 1024 * 1024,
            max_result_bytes: 1024 * 1024,
            max_job_secs: 300,
            max_jobs: 2,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub workspace: PathBuf,
    pub sources: Vec<SourceConfig>,
    #[serde(default)]
    pub limits: Limits,
    /// Only case-owned derived writes. No source/index mutation is enabled.
    #[serde(default)]
    pub allow_derived_writes: bool,
}

pub struct Source {
    pub id: String,
    pub name: String,
    pub path: PathBuf,
    pub kind: SourceKind,
    pub evidence_id: i64,
    pub format: String,
    pub body_options: Arc<BodyOpenOptions>,
    pub origin_group: Option<String>,
    pub initial_index: Option<PathBuf>,
    fingerprint: String,
    components: Vec<PathBuf>,
}
impl Source {
    pub fn validate(&self) -> Result<()> {
        if component_fingerprint(&self.components)? != self.fingerprint {
            bail!(
                "Source {} changed; reopen the manifest before further analysis",
                self.id
            );
        }
        Ok(())
    }
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

pub struct Context {
    pub sources: BTreeMap<String, Arc<Source>>,
    pub workspace: PathBuf,
    pub limits: Limits,
    pub allow_derived_writes: bool,
    pub(crate) journal: SqlitePool,
    active_indexes: RwLock<BTreeMap<String, PathBuf>>,
    admitted_indexes: RwLock<BTreeMap<String, (String, SqlitePool)>>,
    pub(crate) source_jobs: BTreeMap<String, Arc<tokio::sync::RwLock<()>>>,
    _workspace_lock: File,
}

impl Context {
    pub async fn from_file(path: &Path) -> Result<Arc<Self>> {
        use tokio::io::AsyncReadExt;
        let file = tokio::fs::File::open(path).await?;
        let mut bytes = Vec::new();
        file.take(1024 * 1024 + 1).read_to_end(&mut bytes).await?;
        if bytes.len() > 1024 * 1024 {
            bail!("Manifest exceeds 1 MiB");
        }
        let mut manifest: Manifest = serde_json::from_slice(&bytes)?;
        let base = path
            .canonicalize()?
            .parent()
            .context("Manifest has no parent")?
            .to_path_buf();
        if manifest.workspace.is_relative() {
            manifest.workspace = base.join(&manifest.workspace);
        }
        for source in &mut manifest.sources {
            if source.path.is_relative() {
                source.path = base.join(&source.path);
            }
            if let Some(index) = &mut source.index_path {
                if index.is_relative() {
                    *index = base.join(&*index);
                }
            }
        }
        Self::open(manifest).await
    }

    pub async fn open(manifest: Manifest) -> Result<Arc<Self>> {
        Self::open_with_credentials(manifest, BTreeMap::new()).await
    }

    pub async fn open_with_credentials(
        manifest: Manifest,
        credentials: BTreeMap<String, Arc<BodyOpenOptions>>,
    ) -> Result<Arc<Self>> {
        let limits = &manifest.limits;
        if manifest.sources.is_empty()
            || manifest.sources.len() > 64
            || limits.max_rows == 0
            || limits.max_rows > 2000
            || limits.max_read_bytes == 0
            || limits.max_read_bytes > 4 * 1024 * 1024
            || limits.max_result_bytes < 4096
            || limits.max_result_bytes > 16 * 1024 * 1024
            || limits.max_file_bytes == 0
            || limits.max_file_bytes > 1024 * 1024 * 1024
            || limits.max_job_secs == 0
            || limits.max_job_secs > 3600
            || limits.max_jobs == 0
            || limits.max_jobs > 8
        {
            bail!("Invalid manifest source count or host resource limits");
        }
        // Validate source separation before creating anything in the workspace.
        let workspace = absolute_normalized(&manifest.workspace)?;
        let mut sources = BTreeMap::new();
        for config in manifest.sources {
            if !valid_id(&config.id) || sources.contains_key(&config.id) {
                bail!("Source IDs must be unique lowercase identifiers");
            }
            let path = config
                .path
                .canonicalize()
                .with_context(|| format!("Cannot open registered source {}", config.id))?;
            let meta = std::fs::metadata(&path)?;
            if (config.kind == SourceKind::Folder) != meta.is_dir()
                || (!meta.is_file() && !meta.is_dir())
            {
                bail!("Registered source kind does not match its file type");
            }
            if workspace.starts_with(&path) || path.starts_with(&workspace) {
                bail!("Workspace and original evidence must not contain or alias one another");
            }
            let index = config.index_path.map(|p| p.canonicalize()).transpose()?;
            if let Some(index) = &index {
                if index == &path
                    || index.starts_with(&workspace)
                    || (meta.is_dir() && index.starts_with(&path))
                    || same_file(index, &path)?
                {
                    bail!("Supplied indexes must be separate from original evidence and the derived workspace");
                }
            }
            let evidence_id = crate::types::identifier(&config.evidence_id, "evidence_id")?;
            let body_options = credentials.get(&config.id).cloned().unwrap_or_default();
            let mut components = vec![path.clone()];
            if config.kind != SourceKind::Folder {
                let selected = path.clone();
                let format = config.format.clone();
                let options = body_options.clone();
                components = tokio::task::spawn_blocking(move || -> Result<Vec<PathBuf>> {
                    let body = exhume_body::Body::open(
                        selected.to_string_lossy().into_owned(),
                        &format,
                        &options,
                    )
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    body.backing_paths().map_err(anyhow::Error::msg)
                })
                .await??;
                components.push(path.clone());
                components.sort();
                components.dedup();
            }
            for component in &components {
                let component = component.canonicalize()?;
                if workspace.starts_with(&component) || component.starts_with(&workspace) {
                    bail!("Workspace overlaps an evidence backing component");
                }
                if let Some(index) = &index {
                    if same_file(index, &component)? {
                        bail!("Supplied index aliases an evidence backing component");
                    }
                }
            }
            let source = Source {
                fingerprint: component_fingerprint(&components)?,
                components,
                id: config.id.clone(),
                name: if config.name.is_empty() {
                    config.id.clone()
                } else {
                    config.name
                },
                path,
                kind: config.kind,
                evidence_id,
                format: config.format,
                body_options,
                origin_group: config.origin_group,
                initial_index: index,
            };
            sources.insert(config.id, Arc::new(source));
        }
        std::fs::create_dir_all(&workspace)?;
        let workspace = workspace.canonicalize()?;
        for source in sources.values() {
            if workspace.starts_with(&source.path) || source.path.starts_with(&workspace) {
                bail!("Workspace resolves inside original evidence");
            }
        }
        let lock_path = workspace.join(".exhume-mcp.lock");
        reject_alias(&lock_path)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        fs2::FileExt::try_lock_exclusive(&lock)
            .context("This workspace already has an active MCP server")?;
        for dir in ["indexes", "retrieval", "assets"] {
            std::fs::create_dir_all(workspace.join(dir))?;
            ensure_confined(&workspace, &workspace.join(dir))?;
        }
        let journal_path = workspace.join("exhume-mcp.sqlite");
        reject_alias(&journal_path)?;
        if journal_path.exists() {
            let existing = SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(
                    SqliteConnectOptions::new()
                        .filename(&journal_path)
                        .read_only(true)
                        .create_if_missing(false),
                )
                .await?;
            let application: i32 = sqlx::query_scalar("PRAGMA application_id")
                .fetch_one(&existing)
                .await?;
            existing.close().await;
            if application != 0x45584d43 {
                bail!("Workspace database is not an Exhume MCP journal; it was not modified");
            }
        }
        let journal = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(&journal_path)
                    .create_if_missing(true)
                    .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
                    .busy_timeout(Duration::from_secs(5)),
            )
            .await?;
        sqlx::query("PRAGMA application_id=1163414851")
            .execute(&journal)
            .await?;
        sqlx::query("CREATE TABLE IF NOT EXISTS server_grant(id INTEGER PRIMARY KEY CHECK(id=1),fingerprint TEXT NOT NULL)").execute(&journal).await?;
        let grant=hex::encode(Sha256::digest(serde_json::to_vec(&sources.iter().map(|(id,s)|json!({"id":id,"source":s.fingerprint(),"evidence_id":s.evidence_id,"kind":s.kind,"index":s.initial_index,"origin_group":s.origin_group})).collect::<Vec<_>>())?));
        let stored: Option<String> =
            sqlx::query_scalar("SELECT fingerprint FROM server_grant WHERE id=1")
                .fetch_optional(&journal)
                .await?;
        if stored.as_ref().is_some_and(|stored| stored != &grant) {
            bail!("Workspace belongs to a different source grant; choose a separate workspace");
        }
        sqlx::query("INSERT OR IGNORE INTO server_grant VALUES(1,?)")
            .bind(grant)
            .execute(&journal)
            .await?;
        sqlx::raw_sql("CREATE TABLE IF NOT EXISTS operations(id TEXT PRIMARY KEY,tool TEXT NOT NULL,arguments TEXT NOT NULL,status TEXT NOT NULL,result TEXT,started_at INTEGER NOT NULL,finished_at INTEGER); CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,operation_id TEXT NOT NULL,tool TEXT NOT NULL,status TEXT NOT NULL,progress TEXT,result TEXT,error TEXT,created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS source_indexes(source_id TEXT PRIMARY KEY,source_fingerprint TEXT NOT NULL,path TEXT NOT NULL); CREATE TABLE IF NOT EXISTS assets(id TEXT PRIMARY KEY,source_id TEXT NOT NULL,source_fingerprint TEXT NOT NULL,path TEXT NOT NULL,mime TEXT NOT NULL,sha256 TEXT NOT NULL,size_bytes INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS file_handles(source_id TEXT NOT NULL,source_fingerprint TEXT NOT NULL,partition_id TEXT NOT NULL,file_id TEXT NOT NULL,path TEXT NOT NULL,PRIMARY KEY(source_id,partition_id,file_id));").execute(&journal).await?;
        sqlx::query("UPDATE jobs SET status='interrupted',error='Server stopped before this operation completed; no completion is claimed',updated_at=unixepoch() WHERE status IN ('queued','running','cancelling')").execute(&journal).await?;
        sqlx::query("UPDATE operations SET status='interrupted',finished_at=unixepoch() WHERE status='running'").execute(&journal).await?;
        let mut active = BTreeMap::new();
        for row in sqlx::query("SELECT source_id,source_fingerprint,path FROM source_indexes")
            .fetch_all(&journal)
            .await?
        {
            let id: String = row.try_get("source_id")?;
            if sources
                .get(&id)
                .is_some_and(|s| s.fingerprint() == row.get::<String, _>("source_fingerprint"))
            {
                let path = PathBuf::from(row.try_get::<String, _>("path")?);
                ensure_confined(&workspace, &path)?;
                if path.is_file() {
                    active.insert(id, path);
                }
            }
        }
        let source_jobs = sources
            .keys()
            .map(|id| (id.clone(), Arc::new(tokio::sync::RwLock::new(()))))
            .collect();
        let ctx = Arc::new(Self {
            sources,
            workspace,
            limits: manifest.limits,
            allow_derived_writes: manifest.allow_derived_writes,
            journal,
            active_indexes: RwLock::new(active),
            admitted_indexes: RwLock::default(),
            source_jobs,
            _workspace_lock: lock,
        });
        for source in ctx.sources.values() {
            if ctx.index_path(source).is_ok() {
                drop(ctx.index_pool(source).await?);
            }
        }
        Ok(ctx)
    }

    pub fn source(&self, id: &str) -> Result<Arc<Source>> {
        let source = self
            .sources
            .get(id)
            .cloned()
            .context("Source is not registered in this server's grant")?;
        source.validate()?;
        Ok(source)
    }
    /// Keep a publication stable for a bounded native operation; no model/network await.
    pub(crate) async fn read_scope(
        &self,
        args: &Value,
    ) -> Result<Vec<tokio::sync::OwnedRwLockReadGuard<()>>> {
        fn collect(value: &Value, ids: &mut std::collections::BTreeSet<String>) {
            match value {
                Value::Object(map) => {
                    for (key, value) in map {
                        if key == "source_id" {
                            if let Some(id) = value.as_str() {
                                ids.insert(id.into());
                            }
                        } else {
                            collect(value, ids);
                        }
                    }
                }
                Value::Array(values) => {
                    for value in values {
                        collect(value, ids);
                    }
                }
                _ => {}
            }
        }
        let mut ids = std::collections::BTreeSet::new();
        collect(args, &mut ids);
        let mut leases = Vec::new();
        for id in ids {
            self.source(&id)?;
            let lock = self
                .source_jobs
                .get(&id)
                .context("Missing source execution gate")?
                .clone();
            leases.push(lock.read_owned().await);
        }
        Ok(leases)
    }
    pub fn index_path(&self, source: &Source) -> Result<PathBuf> {
        source.validate()?;
        self.active_indexes
            .read()
            .map_err(|_| anyhow::anyhow!("Index catalog lock failed"))?
            .get(&source.id)
            .cloned()
            .or_else(|| source.initial_index.clone())
            .context("No index is available; run an authorized index.build job first")
    }
    pub async fn index_pool(&self, source: &Source) -> Result<SqlitePool> {
        let path = self.index_path(source)?;
        let signature = index_fingerprint(&path)?;
        if let Some((cached_signature, pool)) = self
            .admitted_indexes
            .read()
            .map_err(|_| anyhow::anyhow!("Index admission lock failed"))?
            .get(&source.id)
        {
            if cached_signature == &signature && !pool.is_closed() {
                return Ok(pool.clone());
            }
        }
        let pool = SqlitePoolOptions::new()
            .max_connections(2)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(&path)
                    .read_only(true)
                    .create_if_missing(false)
                    .busy_timeout(Duration::from_secs(5)),
            )
            .await?;
        let rows: Vec<(i64, String)> =
            sqlx::query_as("SELECT id,path FROM evidence ORDER BY id LIMIT 2")
                .fetch_all(&pool)
                .await?;
        if rows.len() != 1
            || rows[0].0 != source.evidence_id
            || Path::new(&rows[0].1).canonicalize()? != source.path
        {
            pool.close().await;
            bail!("Index metadata does not match the registered source");
        }
        // Reject foreign/orphan source rows without ever modifying the supplied DB.
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
        )
        .fetch_all(&pool)
        .await?;
        for table in tables {
            let columns: Vec<String> = sqlx::query_scalar("SELECT name FROM pragma_table_info(?)")
                .bind(&table)
                .fetch_all(&pool)
                .await?;
            if columns.iter().any(|c| c == "evidence_id") {
                let quoted = table.replace('"', "\"\"");
                let foreign:Option<i64>=sqlx::query_scalar(&format!("SELECT 1 FROM \"{quoted}\" WHERE evidence_id IS NULL OR evidence_id != ? LIMIT 1")).bind(source.evidence_id).fetch_optional(&pool).await?;
                if foreign.is_some() {
                    pool.close().await;
                    bail!("Index contains records outside the registered source");
                }
            }
        }
        if index_fingerprint(&path)? != signature {
            pool.close().await;
            bail!("Index changed during source admission; retry with a stable publication");
        }
        self.admitted_indexes
            .write()
            .map_err(|_| anyhow::anyhow!("Index admission lock failed"))?
            .insert(source.id.clone(), (signature, pool.clone()));
        Ok(pool)
    }
    pub fn managed_index_path(&self, id: &str) -> PathBuf {
        self.workspace.join("indexes").join(format!("{id}.sqlite"))
    }
    pub fn retrieval_path(&self, source: &Source) -> PathBuf {
        let path = self
            .index_path(source)
            .unwrap_or_else(|_| self.managed_index_path(&source.id));
        self.retrieval_path_for(source, &path)
    }
    pub fn retrieval_path_for(&self, source: &Source, index: &Path) -> PathBuf {
        let hash = hex::encode(Sha256::digest(index.to_string_lossy().as_bytes()));
        self.workspace
            .join("retrieval")
            .join(format!("{}-{}.sqlite", source.id, &hash[..24]))
    }
    pub async fn publish_index(&self, source: &Source, path: PathBuf) -> Result<()> {
        if !self.allow_derived_writes {
            bail!("Host manifest does not authorize derived index writes");
        }
        source.validate()?;
        ensure_confined(&self.workspace, &path)?;
        reject_alias(&path)?;
        let path = path.canonicalize()?;
        sqlx::query("INSERT INTO source_indexes(source_id,source_fingerprint,path) VALUES(?,?,?) ON CONFLICT(source_id) DO UPDATE SET source_fingerprint=excluded.source_fingerprint,path=excluded.path").bind(&source.id).bind(source.fingerprint()).bind(path.to_string_lossy().as_ref()).execute(&self.journal).await?;
        self.active_indexes
            .write()
            .map_err(|_| anyhow::anyhow!("Index catalog lock failed"))?
            .insert(source.id.clone(), path);
        Ok(())
    }
    pub async fn remember_file(&self, file: &FileRef, path: &str) -> Result<()> {
        let source = self.source(&file.source_id)?;
        crate::types::identifier(&file.partition_id, "partition_id")?;
        crate::types::filesystem_identifier(&file.file_id)?;
        if path.len() > 8192
            || path.contains('\0')
            || path.replace('\\', "/").split('/').any(|p| p == "..")
        {
            bail!("Invalid logical source path");
        }
        sqlx::query("INSERT INTO file_handles VALUES(?,?,?,?,?) ON CONFLICT(source_id,partition_id,file_id) DO NOTHING").bind(&source.id).bind(source.fingerprint()).bind(&file.partition_id).bind(&file.file_id).bind(path).execute(&self.journal).await?;
        let binding:(String,String)=sqlx::query_as("SELECT source_fingerprint,path FROM file_handles WHERE source_id=? AND partition_id=? AND file_id=?").bind(&source.id).bind(&file.partition_id).bind(&file.file_id).fetch_one(&self.journal).await?;
        if binding.0 != source.fingerprint() || binding.1 != path {
            bail!("Filesystem identifier has conflicting path occurrences; register these filesystems as separate sources");
        }
        Ok(())
    }
    pub async fn remembered_file_path(&self, file: &FileRef) -> Result<Option<String>> {
        let source = self.source(&file.source_id)?;
        Ok(sqlx::query_scalar("SELECT path FROM file_handles WHERE source_id=? AND source_fingerprint=? AND partition_id=? AND file_id=?").bind(&source.id).bind(source.fingerprint()).bind(&file.partition_id).bind(&file.file_id).fetch_optional(&self.journal).await?)
    }
    pub async fn register_asset(
        &self,
        source_id: &str,
        name: &str,
        mime: &str,
        bytes: Vec<u8>,
    ) -> Result<Value> {
        if !self.allow_derived_writes {
            bail!("Host manifest does not authorize derived exports");
        }
        let source = self.source(source_id)?;
        if bytes.len() as u64 > self.limits.max_file_bytes {
            bail!("Derived asset exceeds host file limit");
        }
        let id = uuid::Uuid::new_v4().to_string();
        let path = self.workspace.join("assets").join(&id);
        ensure_confined(&self.workspace, &path)?;
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)?;
        use std::io::Write;
        file.write_all(&bytes)?;
        file.sync_all()?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        sqlx::query("INSERT INTO assets VALUES(?,?,?,?,?,?,?)")
            .bind(&id)
            .bind(source_id)
            .bind(source.fingerprint())
            .bind(path.to_string_lossy().as_ref())
            .bind(mime)
            .bind(&sha256)
            .bind(bytes.len() as i64)
            .execute(&self.journal)
            .await?;
        Ok(
            json!({"uri":format!("exhume://assets/{id}"),"name":name,"mime_type":mime,"sha256":sha256,"size_bytes":bytes.len().to_string(),"source_id":source_id}),
        )
    }
    pub async fn read_asset(&self, uri: &str) -> Result<(String, Vec<u8>)> {
        let tail = uri
            .strip_prefix("exhume://assets/")
            .filter(|s| s.len() <= 1024)
            .context("Invalid resource URI")?;
        let (id, query) = tail
            .split_once('?')
            .map_or((tail, None), |(id, q)| (id, Some(q)));
        uuid::Uuid::parse_str(id).context("Invalid resource URI")?;
        let row = sqlx::query("SELECT * FROM assets WHERE id=?")
            .bind(id)
            .fetch_optional(&self.journal)
            .await?
            .context("Resource not found")?;
        let source = self.source(row.get("source_id"))?;
        if source.fingerprint() != row.get::<String, _>("source_fingerprint") {
            bail!("Resource source identity changed");
        }
        let path = PathBuf::from(row.get::<String, _>("path"));
        ensure_confined(&self.workspace, &path)?;
        reject_alias(&path)?;
        let meta = tokio::fs::metadata(&path).await?;
        let mut offset = None;
        let mut length = None;
        if let Some(query) = query {
            for pair in query.split('&') {
                let (key, value) = pair.split_once('=').context("Invalid resource range")?;
                let n: usize = value
                    .parse()
                    .context("Resource range must contain unsigned decimal integers")?;
                match key {
                    "offset" if offset.is_none() => offset = Some(n),
                    "length" if length.is_none() => length = Some(n),
                    _ => bail!("Unknown or repeated resource range field"),
                }
            }
            if offset.is_none() || length.is_none() {
                bail!("Resource ranges require both offset and length");
            }
        }
        let offset = offset.unwrap_or(0);
        let size = usize::try_from(meta.len())?;
        let length = length.unwrap_or(size);
        if (length == 0 && size > 0) || length > self.limits.max_read_bytes || offset > size {
            bail!("Resource requires a bounded URI range: ?offset=0&length=65536");
        }
        let end = offset
            .checked_add(length)
            .context("Resource range overflow")?
            .min(size);
        let expected = row.get::<String, _>("sha256");
        let maximum = self.limits.max_file_bytes;
        let bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            use std::io::Read;
            let mut file = File::open(path)?;
            let size = file.metadata()?.len();
            if size > maximum {
                bail!("Derived resource exceeds host file limit");
            }
            let mut hash = Sha256::new();
            let mut result = Vec::with_capacity(end - offset);
            let mut position = 0usize;
            let mut buffer = [0u8; 65536];
            loop {
                let n = file.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                hash.update(&buffer[..n]);
                let chunk_end = position.checked_add(n).context("Resource size overflow")?;
                let from = offset.max(position);
                let to = end.min(chunk_end);
                if from < to {
                    result.extend_from_slice(&buffer[from - position..to - position]);
                }
                position = chunk_end;
                if position as u64 > maximum {
                    bail!("Derived resource grew beyond host file limit");
                }
            }
            if hex::encode(hash.finalize()) != expected {
                bail!("Derived resource digest changed");
            }
            Ok(result)
        })
        .await??;
        Ok((row.get("mime"), bytes))
    }
    pub async fn revision(&self, id: &str) -> Result<Value> {
        let source = self.source(id)?;
        let index_revision = if let Ok(path) = self.index_path(&source) {
            Some(index_fingerprint(&path)?)
        } else {
            None
        };
        Ok(
            json!({"source_id":id,"evidence_id":source.evidence_id.to_string(),"metadata_fingerprint":source.fingerprint(),"index_metadata_fingerprint":index_revision,"acquisition_hash_verified":false}),
        )
    }
    pub async fn enrich(
        &self,
        tool: &str,
        operation_id: &str,
        result: OperationData,
    ) -> Result<Value> {
        let mut sources = Vec::new();
        for id in &result.source_ids {
            sources.push(self.revision(id).await?);
        }
        let status = if result.truncated && result.status == crate::types::OperationStatus::Complete
        {
            crate::types::OperationStatus::Partial
        } else {
            result.status
        };
        Ok(
            json!({"schema_version":"exhume-operation-v1","operation_id":operation_id,"tool":tool,"status":status,"data":result.data,"sources":sources,"coverage":{"operation_complete":status==crate::types::OperationStatus::Complete,"truncated":result.truncated,"source_complete":result.source_complete,"limitations":result.limitations},"next_cursor":result.next_cursor}),
        )
    }
}

pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 48
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}
pub(crate) fn fingerprint(path: &Path) -> Result<String> {
    let m = std::fs::metadata(path)?;
    let modified = m.modified()?.duration_since(UNIX_EPOCH)?.as_nanos();
    #[cfg(unix)]
    let identity = {
        use std::os::unix::fs::MetadataExt;
        format!("{}:{}", m.dev(), m.ino())
    };
    #[cfg(not(unix))]
    let identity = path.canonicalize()?.to_string_lossy().into_owned();
    Ok(hex::encode(Sha256::digest(format!(
        "{}:{}:{}:{identity}",
        path.display(),
        m.len(),
        modified
    ))))
}
fn component_fingerprint(paths: &[PathBuf]) -> Result<String> {
    let mut hash = Sha256::new();
    for path in paths {
        hash.update(fingerprint(path)?);
    }
    Ok(hex::encode(hash.finalize()))
}
fn index_fingerprint(path: &Path) -> Result<String> {
    let main = fingerprint(path)?;
    let wal = PathBuf::from(format!("{}-wal", path.display()));
    let journal = PathBuf::from(format!("{}-journal", path.display()));
    Ok(format!(
        "{main}:{}:{}",
        if wal.is_file() {
            fingerprint(&wal)?
        } else {
            "no-wal".into()
        },
        if journal.is_file() {
            fingerprint(&journal)?
        } else {
            "no-journal".into()
        }
    ))
}
pub(crate) fn same_file(a: &Path, b: &Path) -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let a = std::fs::metadata(a)?;
        let b = std::fs::metadata(b)?;
        Ok(a.dev() == b.dev() && a.ino() == b.ino())
    }
    #[cfg(not(unix))]
    {
        Ok(a.canonicalize()? == b.canonicalize()?)
    }
}
pub(crate) fn reject_alias(path: &Path) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            bail!("Derived paths must not be symlinks");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.is_file() && meta.nlink() > 1 {
                bail!("Derived files must not have hard-link aliases");
            }
        }
    }
    Ok(())
}
pub(crate) fn ensure_confined(root: &Path, path: &Path) -> Result<()> {
    let canonical = if path.exists() {
        path.canonicalize()?
    } else {
        path.parent()
            .context("Derived path has no parent")?
            .canonicalize()?
            .join(path.file_name().context("Derived path has no filename")?)
    };
    if !canonical.starts_with(root) || canonical == root {
        bail!("Derived path escapes workspace");
    }
    reject_alias(path)?;
    Ok(())
}
fn absolute_normalized(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut existing = absolute.as_path();
    let mut tail = Vec::new();
    while !existing.exists() {
        tail.push(
            existing
                .file_name()
                .context("Invalid workspace path")?
                .to_os_string(),
        );
        existing = existing.parent().context("Invalid workspace parent")?;
    }
    let mut normalized = existing.canonicalize()?;
    for part in tail.into_iter().rev() {
        if part == ".." {
            bail!("Workspace must not contain traversal components");
        }
        normalized.push(part);
    }
    Ok(normalized)
}
