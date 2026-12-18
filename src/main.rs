use anyhow::{Context as _, Result};
use clap::{ArgGroup, Parser, ValueEnum};
use exhume_mcp::{
    context::{Context, Limits, Manifest, SourceConfig, SourceKind},
    server::McpServer,
    Service,
};
use rmcp::ServiceExt;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "exhume-mcp",
    version,
    about = "Scoped Exhume forensic tools over MCP stdio; no AI account required",
    group(ArgGroup::new("input").args(["manifest", "source"]).required(true))
)]
struct Args {
    /// Host-selected source manifest. Relative paths resolve beside this file.
    #[arg(long)]
    manifest: Option<PathBuf>,
    /// Host-selected evidence folder or disk image. Does not require an index.
    #[arg(long, requires = "workspace")]
    source: Option<PathBuf>,
    /// Separate directory for derived indexes, exports and durable job history.
    #[arg(long, requires = "source")]
    workspace: Option<PathBuf>,
    /// Optional existing canonical index to open read-only.
    #[arg(long, requires = "source")]
    index: Option<PathBuf>,
    /// Identifier used in tool arguments when starting with --source.
    #[arg(long, default_value = "evidence", requires = "source")]
    source_id: String,
    /// Evidence identifier stored in the canonical index.
    #[arg(long, default_value = "1", requires = "source")]
    evidence_id: String,
    /// Defaults to folder for directories, disk for files; logical skips partition discovery.
    #[arg(long, requires = "source")]
    kind: Option<Kind>,
    /// Image container format when starting with --source.
    #[arg(long, default_value = "auto", requires = "source")]
    format: String,
    /// Authorize workspace-only index builds and exports when using --source.
    #[arg(long, requires = "source")]
    allow_derived_writes: bool,
    /// Per-job time budget in seconds (1..=3600); defaults to 300.
    #[arg(long, requires = "source", value_parser = clap::value_parser!(u64).range(1..=3600))]
    max_job_secs: Option<u64>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Kind {
    Folder,
    Disk,
    Logical,
}

impl Args {
    async fn context(self) -> Result<std::sync::Arc<Context>> {
        if let Some(path) = self.manifest {
            return Context::from_file(&path).await;
        }
        let path = self.source.context("Provide --manifest or --source")?;
        let workspace = self
            .workspace
            .context("--source requires a separate --workspace directory")?;
        let metadata = std::fs::metadata(&path).context("Cannot inspect selected evidence")?;
        let kind = match self.kind {
            Some(Kind::Folder) => SourceKind::Folder,
            Some(Kind::Disk) => SourceKind::Disk,
            Some(Kind::Logical) => SourceKind::Logical,
            None if metadata.is_dir() => SourceKind::Folder,
            None => SourceKind::Disk,
        };
        let mut limits = Limits::default();
        if let Some(seconds) = self.max_job_secs {
            limits.max_job_secs = seconds;
        }
        Context::open(Manifest {
            workspace,
            sources: vec![SourceConfig {
                name: self.source_id.clone(),
                id: self.source_id,
                path,
                kind,
                index_path: self.index,
                evidence_id: self.evidence_id,
                format: self.format,
                origin_group: None,
            }],
            limits,
            allow_derived_writes: self.allow_derived_writes,
        })
        .await
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let context = args.context().await?;
    let service = Service::new(context);
    let jobs = service.jobs.clone();
    let server = McpServer::new(service);
    let running = server.serve(rmcp::transport::stdio()).await?;
    let stop = running.cancellation_token();
    tokio::select! {
        result=running.waiting()=>{result?;},
        signal=tokio::signal::ctrl_c()=>{signal?;stop.cancel();},
    }
    jobs.shutdown().await;
    Ok(())
}
