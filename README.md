# Exhume MCP

Native Exhume forensic operations as a Rust library and a local MCP stdio server.
It has no agent, model-provider, Tauri or memory dependency. It invokes Exhume's
library APIs directly; it does not launch shell commands or wrap CLI output.

## Run

From the Exhume workspace:

```sh
cargo build -p exhume_mcp --locked
./target/debug/exhume-mcp --manifest /absolute/path/to/manifest.json
```

### Start from unindexed evidence

No existing database or hand-written manifest is required. Configure the MCP
host to launch:

```sh
./target/debug/exhume-mcp \
  --source /absolute/path/to/evidence \
  --workspace /absolute/path/to/case/mcp-workspace \
  --allow-derived-writes \
  --max-job-secs 3600
```

Directories default to `folder`; files default to `disk` for partition discovery.
Use `--kind logical` for a standalone filesystem image. Relative CLI paths resolve
from the process working directory, so absolute paths are recommended in MCP host
configuration. The default source ID is `evidence`; `--source-id` and
`--evidence-id` can override it and the canonical evidence identifier. Ordinary
queries are available without `--allow-derived-writes`, but index builds and
exports require that explicit host grant.

After connecting, the investigator/model can inspect `evidence.describe`,
`storage.partitions` and `index.status`, then call:

```json
{"name":"index.build","arguments":{"source_id":"evidence","mode":"all"}}
```

This queues the native inventory, signature identification, supported artefact
parsers and retrieval build. Follow the returned `data.job_id` with `jobs.status`
and `jobs.result`. Starting the server alone does not reparse evidence. Restart
with the same source/workspace arguments to recover its published index and job
history. Keep the source grant unchanged: do not add a workspace-built index as
`--index`; that flag is only for a separately supplied existing index.

### Connect an indexer-produced manifest

The indexer can emit the manifest after indexing:

```sh
cargo run -p exhume_indexer --locked -- \
  --body /absolute/path/to/evidence \
  --database /absolute/path/to/case/evidence.sqlite \
  --identify-files --extract-artefacts --no-progress \
  --mcp-manifest /absolute/path/to/case/manifest.json \
  --mcp-workspace /absolute/path/to/case/mcp-workspace
```

Then configure the host to launch `exhume-mcp --manifest /absolute/path/to/case/manifest.json`.
The opt-in export grants derived writes only in the selected workspace, uses
absolute source/index paths, and refuses to replace an existing manifest.
Keep the manifest outside the derived workspace and original evidence.
Partial coverage remains explicit in the index; failed or cancelled runs do not
publish a manifest. Image inputs still require the indexer's partition arguments.
The canonical index must describe exactly one evidence source. A separately built
indexer search sidecar is not automatically adopted: use `index.build` with
`mode: "retrieval"` when the MCP workspace needs its retrieval projection.

### Select sources with a manifest

The host supplies a manifest, for example:

```json
{
  "workspace": "./derived",
  "allow_derived_writes": true,
  "sources": [{
    "id": "laptop",
    "name": "Laptop",
    "path": "./evidence",
    "kind": "folder",
    "evidence_id": "1",
    "index_path": "./existing-index.sqlite"
  }]
}
```

Paths resolve relative to the manifest. Omit `index_path` when starting without
an index. Source kinds are `folder`, `disk`, and `logical`; `format` defaults to
`auto`. Index metadata must identify the exact registered evidence source and
decimal `evidence_id`. Imported indexes are opened read-only. Source IDs must be
unique lowercase identifiers. A workspace must be separate from evidence and
supplied indexes, and is bound to this source grant. One server owns each workspace.

For a compatible MCP host, configure the built executable with arguments:

```json
{
  "mcpServers": {
    "exhume": {
      "command": "/absolute/path/to/exhume-mcp",
      "args": ["--manifest", "/absolute/path/to/manifest.json"]
    }
  }
}
```

The official Rust MCP SDK handles modern discovery/per-request metadata and
legacy initialize-based clients. stdout is reserved for MCP; diagnostics use
stderr. This release offers stdio only; no unauthenticated network listener is
started. Any external client receiving results is an authorized data recipient;
its later model routing is outside this server's control.

## Tools

| Family | Operations |
| --- | --- |
| Evidence | `evidence.list`, `evidence.describe`, `evidence.coverage` |
| Storage | `storage.partitions`, `storage.volumes` |
| Files | `files.list`, `files.stat`, `files.read`, `files.hash`, `files.export` |
| Indexing | `index.status`, `index.build` |
| Records | `records.search`, `records.fetch`, `records.aggregate`, `records.traverse` |
| Timeline | `timeline.query` |
| Relationships | `relationships.compare` |
| Artefacts | `artefacts.parsers`, `artefacts.discover`, `artefacts.parse` |
| File contents | `content.search` |
| Jobs | `jobs.list`, `jobs.status`, `jobs.result`, `jobs.cancel` |

`tools/list` supplies exact JSON Schemas. Inputs are validated before execution
and journaling. File/partition/record identifiers cross MCP as decimal strings;
filesystem IDs are not index row IDs. Files can be selected using registered
references or confined evidence-relative paths. Traversal, symlink escapes and
special files are rejected. There is no unrestricted host file or SQL tool.
Interactive directory listings are limited to 8,192 native entries; use the
indexed record search for larger directories. Conflicting path occurrences of
the same file identifier are rejected; mounted filesystems with overlapping IDs
should be registered separately. Partition chains and LVM metadata have explicit
native depth, extent and input-size bounds.

For example, count indexed canonical messages by their producer:

```json
{
  "name": "records.aggregate",
  "arguments": {
    "source_id": "laptop",
    "filters": {"kind": "mobile.communication.message"},
    "group_by": "parser"
  }
}
```

Counts cover all matching canonical rows, rather than top-k search hits. Time
filters select records with matching indexed timeline events before grouping.
Timeline filters also run before pagination. Cursors bind to source, query and
publication; stale or mismatched cursors are rejected.

Keyword search covers indexed names, paths and parser text. `content.search`
searches actual indexed source files through `exhume_grep`. These are distinct
coverage domains. `records.traverse` returns existing source-backed relationships,
not inferred proof of identity. Relationships currently use native canonical
`chat.v1` rules; unknown source independence remains explicit. Semantic embedding
generation and general cross-application identity resolution are not added here.

## Processing and jobs

`index.build`, parser invocation, content search and expensive file operations
return an accepted job handle. Poll `jobs.status`, retrieve `jobs.result`, or
request `jobs.cancel`. Results and status survive restart; queued/running jobs
become `interrupted`, never silently completed or automatically replayed.
Cancellation is cooperative and native reads may finish their current bounded
chunk. Limits bound concurrency, input, returned rows, bytes and duration.

`index.build` supports `inventory`, `all` and `retrieval` modes. `all` inventories
files, identifies signatures, discovers/parses known artefacts, and builds the
retrieval sidecar. `retrieval` creates a consistent SQLite snapshot, including
committed WAL content, and builds search without re-extracting artefacts. Builds
stage unique workspace files and publish only completed snapshots. A failed or
cancelled job does not overwrite the supplied index or a prior published result.

Derived index builds and file exports require `allow_derived_writes: true` in the
host manifest; model arguments cannot grant it. Ordinary queries need no approval
prompt. Exports are confined generated assets, returned as `exhume://assets/...`
resources with digests, rather than arbitrary destination paths.
Large resources can be read using explicit bounded URI ranges such as
`exhume://assets/<id>?offset=0&length=65536`; each read verifies the asset digest.

The public library `Context::open_with_credentials` accepts host-owned image
credentials separately from serialized manifests and tool arguments. Parser
secret options are rejected before journaling. Missing parser keys/companions
produce `needs_input` with explicit limitations; parsers cannot invent absent
inputs. External executable/OCR, shell and live-machine tools are not exposed.

## Result and integrity contracts

Results use `exhume-operation-v1`, with operation ID, tool, status, data, source
versions, coverage and an optional cursor. Operation completion, output
truncation and original-source completeness are distinct. Completed indexing is
not proof that all original evidence was acquired or decoded. Metadata/index
publication fingerprints detect ordinary changes; they are not acquisition
hashes. Full-file hashes and byte-range digests are identified separately.

Native results and job state are recorded in the workspace SQLite journal.
Resource reads validate the registered source and derived asset digest. Existing
source indexes remain untouched. Unavailable capability, unsupported parser input,
empty result, partial result and execution failure remain different outcomes.

## Verify

```sh
cargo test -p exhume_mcp --locked
cargo clippy -p exhume_mcp --all-targets --locked -- -D warnings
```

Tests use synthetic folders, indexes and RAW partition tables; stdio tests cover
both protocol generations, exact counts, grants and source preservation. Platform
support for image/filesystem formats remains that of the underlying Exhume crates.
