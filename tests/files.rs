use exhume_mcp::{
    context::{Context, Limits, Manifest, SourceConfig, SourceKind},
    files, storage,
    types::Execution,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Arc};
use tokio_util::sync::CancellationToken;

fn execution() -> Execution {
    Execution {
        operation_id: "synthetic-files".into(),
        cancellation: CancellationToken::new(),
        progress: None,
    }
}

async fn context(root: &Path, kind: SourceKind, source: &Path, writes: bool) -> Arc<Context> {
    Context::open(Manifest {
        workspace: root.join("derived"),
        sources: vec![SourceConfig {
            id: "exhibit".into(),
            name: "Synthetic exhibit".into(),
            path: source.to_path_buf(),
            kind,
            index_path: None,
            evidence_id: "1".into(),
            format: "raw".into(),
            origin_group: None,
        }],
        limits: Limits::default(),
        allow_derived_writes: writes,
    })
    .await
    .unwrap()
}

async fn read(ctx: &Context, value: Value) -> anyhow::Result<Value> {
    Ok(files::call(ctx, "files.read", value, &execution())
        .await?
        .data)
}

#[tokio::test]
async fn unindexed_folder_handles_support_exact_range_reads_and_complete_hashes() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("evidence");
    std::fs::create_dir(&source).unwrap();
    let original = b"A synthetic message\nwith two lines.\n";
    std::fs::write(source.join("message.txt"), original).unwrap();
    let ctx = context(root.path(), SourceKind::Folder, &source, true).await;
    let listing = files::call(
        &ctx,
        "files.list",
        json!({"source_id":"exhibit"}),
        &execution(),
    )
    .await
    .unwrap();
    let reference = &listing.data["entries"][0]["reference"];
    assert_eq!(reference["source_id"], "exhibit");
    assert!(reference["file_id"].is_string());
    let range = read(&ctx, json!({"source_id":"exhibit","partition_id":"1","file_id":reference["file_id"],"offset":"2","length":9,"encoding":"utf8"})).await.unwrap();
    assert_eq!(range["content"]["text"], "synthetic");
    assert_eq!(range["complete_file"], false);
    assert!(range["source_sha256"].is_null());
    assert_eq!(
        range["range_sha256"],
        hex::encode(Sha256::digest(b"synthetic"))
    );
    let full = read(
        &ctx,
        json!({"source_id":"exhibit","path":"/message.txt","encoding":"utf8"}),
    )
    .await
    .unwrap();
    assert_eq!(full["complete_file"], true);
    assert_eq!(full["source_sha256"], hex::encode(Sha256::digest(original)));
    assert_eq!(std::fs::read(source.join("message.txt")).unwrap(), original);
    let hash = files::call(
        &ctx,
        "files.hash",
        json!({"source_id":"exhibit","path":"message.txt"}),
        &execution(),
    )
    .await
    .unwrap();
    assert_eq!(hash.data["sha256"], full["source_sha256"]);
}

#[tokio::test]
async fn directory_pages_have_stable_order_and_cannot_reuse_another_directory_cursor() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("evidence");
    std::fs::create_dir(&source).unwrap();
    std::fs::create_dir(source.join("other")).unwrap();
    for name in ["c.txt", "a.txt", "b.txt"] {
        std::fs::write(source.join(name), name).unwrap();
    }
    let ctx = context(root.path(), SourceKind::Folder, &source, false).await;
    let first = files::call(
        &ctx,
        "files.list",
        json!({"source_id":"exhibit","limit":2}),
        &execution(),
    )
    .await
    .unwrap();
    assert_eq!(first.data["entries"][0]["name"], "a.txt");
    assert_eq!(first.data["entries"][1]["name"], "b.txt");
    let cursor = first.next_cursor.unwrap();
    let second = files::call(
        &ctx,
        "files.list",
        json!({"source_id":"exhibit","limit":2,"cursor":cursor}),
        &execution(),
    )
    .await
    .unwrap();
    assert_eq!(second.data["entries"][0]["name"], "c.txt");
    assert_eq!(second.data["entries"][1]["name"], "other");
    assert!(second.next_cursor.is_none());
    assert!(files::call(
        &ctx,
        "files.list",
        json!({"source_id":"exhibit","path":"other","cursor":cursor}),
        &execution()
    )
    .await
    .is_err());
}

#[tokio::test]
async fn exports_are_registered_derived_assets_and_source_bytes_stay_unchanged() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("evidence");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("sample.bin"), [0, 1, 2, 255]).unwrap();
    let ctx = context(root.path(), SourceKind::Folder, &source, true).await;
    let out = files::call(
        &ctx,
        "files.export",
        json!({"source_id":"exhibit","path":"sample.bin"}),
        &execution(),
    )
    .await
    .unwrap();
    let uri = out.data["asset"]["uri"].as_str().unwrap();
    assert!(uri.starts_with("exhume://assets/"));
    let (_, bytes) = ctx.read_asset(uri).await.unwrap();
    assert_eq!(bytes, [0, 1, 2, 255]);
    assert_eq!(std::fs::read(source.join("sample.bin")).unwrap(), bytes);
    assert_eq!(std::fs::read_dir(&source).unwrap().count(), 1);
    assert!(!out.data.to_string().contains(source.to_str().unwrap()));
}

#[tokio::test]
async fn paths_scopes_bounds_and_cancellation_are_enforced_before_data_release() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("evidence");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("message.txt"), b"content").unwrap();
    std::fs::write(root.path().join("secret.txt"), b"outside source").unwrap();
    let ctx = context(root.path(), SourceKind::Folder, &source, false).await;
    for path in [
        "../secret.txt",
        "/../secret.txt",
        "//host/share",
        "C:\\secret.txt",
        "./message.txt",
    ] {
        assert!(
            read(&ctx, json!({"source_id":"exhibit","path":path}))
                .await
                .is_err(),
            "{path}"
        );
    }
    assert!(
        read(&ctx, json!({"source_id":"unknown","path":"message.txt"}))
            .await
            .is_err()
    );
    assert!(read(
        &ctx,
        json!({"source_id":"exhibit","partition_id":"2","path":"message.txt"})
    )
    .await
    .is_err());
    assert!(read(
        &ctx,
        json!({"source_id":"exhibit","path":"message.txt","length":ctx.limits.max_read_bytes+1})
    )
    .await
    .is_err());
    assert!(read(
        &ctx,
        json!({"source_id":"exhibit","path":"message.txt","offset":"8"})
    )
    .await
    .is_err());
    let cancelled = execution();
    cancelled.cancellation.cancel();
    assert!(files::call(
        &ctx,
        "files.read",
        json!({"source_id":"exhibit","path":"message.txt"}),
        &cancelled
    )
    .await
    .is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn symlinks_and_special_files_are_inspectable_but_never_read_as_regular_evidence() {
    use std::{
        os::unix::{fs::symlink, net::UnixListener},
        path::PathBuf,
    };
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("evidence");
    std::fs::create_dir(&source).unwrap();
    let outside = root.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("secret.txt"), b"secret").unwrap();
    symlink(outside.join("secret.txt"), source.join("link")).unwrap();
    symlink(&outside, source.join("escape")).unwrap();
    let _socket = UnixListener::bind(source.join("socket")).unwrap();
    let ctx = context(root.path(), SourceKind::Folder, &source, false).await;
    let stat = files::call(
        &ctx,
        "files.stat",
        json!({"source_id":"exhibit","path":"link"}),
        &execution(),
    )
    .await
    .unwrap();
    assert_eq!(stat.data["kind"], "symlink");
    for path in ["link", "socket", "escape/secret.txt"] {
        assert!(read(&ctx, json!({"source_id":"exhibit","path":path}))
            .await
            .is_err());
    }
    assert_eq!(
        std::fs::read(PathBuf::from(&outside).join("secret.txt")).unwrap(),
        b"secret"
    );
}

#[tokio::test]
async fn raw_mbr_partition_ranges_are_checked_against_logical_image_size() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("evidence.raw");
    let mut image = vec![0u8; 32 * 512];
    image[510..512].copy_from_slice(&[0x55, 0xaa]);
    image[446 + 4] = 0x83;
    image[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    image[446 + 12..446 + 16].copy_from_slice(&8u32.to_le_bytes());
    std::fs::write(&path, &image).unwrap();
    let ctx = context(root.path(), SourceKind::Disk, &path, false).await;
    let out = storage::call(
        &ctx,
        "storage.partitions",
        json!({"source_id":"exhibit"}),
        &execution(),
    )
    .await
    .unwrap();
    assert_eq!(out.data["partitions"][0]["partition_id"], "1");
    assert_eq!(out.data["partitions"][0]["offset_bytes"], "512");
    assert_eq!(out.data["partitions"][0]["size_bytes"], "4096");
    assert_eq!(std::fs::read(&path).unwrap(), image);
    drop(ctx);
    let invalid_root = tempfile::tempdir().unwrap();
    let path = invalid_root.path().join("invalid.raw");
    image[446 + 12..446 + 16].copy_from_slice(&100u32.to_le_bytes());
    std::fs::write(&path, image).unwrap();
    let ctx = context(invalid_root.path(), SourceKind::Disk, &path, false).await;
    assert!(storage::call(
        &ctx,
        "storage.partitions",
        json!({"source_id":"exhibit"}),
        &execution()
    )
    .await
    .is_err());
}

#[tokio::test]
async fn duplicate_native_partition_extents_preserve_distinct_entries() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("duplicate.raw");
    let mut image = vec![0u8; 32 * 512];
    image[510..512].copy_from_slice(&[0x55, 0xaa]);
    for (slot, kind) in [(0, 0x83), (1, 0x07)] {
        let at = 446 + slot * 16;
        image[at + 4] = kind;
        image[at + 8..at + 12].copy_from_slice(&1u32.to_le_bytes());
        image[at + 12..at + 16].copy_from_slice(&8u32.to_le_bytes());
    }
    std::fs::write(&path, &image).unwrap();
    let ctx = context(root.path(), SourceKind::Disk, &path, false).await;
    let out = storage::call(
        &ctx,
        "storage.partitions",
        json!({"source_id":"exhibit"}),
        &execution(),
    )
    .await
    .unwrap();
    assert_eq!(out.data["total"], 2);
    let entries = out.data["partitions"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_ne!(entries[0]["partition_id"], entries[1]["partition_id"]);
    assert_ne!(entries[0]["description"], entries[1]["description"]);
    assert_eq!(std::fs::read(path).unwrap(), image);
}

#[tokio::test]
async fn cyclic_extended_partition_images_fail_without_recursive_traversal() {
    fn entry(image: &mut [u8], sector: usize, slot: usize, kind: u8, start: u32, size: u32) {
        let at = sector * 512;
        image[at + 510..at + 512].copy_from_slice(&[0x55, 0xaa]);
        let p = at + 446 + slot * 16;
        image[p + 4] = kind;
        image[p + 8..p + 12].copy_from_slice(&start.to_le_bytes());
        image[p + 12..p + 16].copy_from_slice(&size.to_le_bytes());
    }
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("cyclic.raw");
    let mut image = vec![0u8; 100 * 512];
    entry(&mut image, 0, 0, 0x0f, 10, 80);
    entry(&mut image, 10, 0, 0x83, 1, 4);
    entry(&mut image, 10, 1, 0x0f, 20, 60);
    entry(&mut image, 30, 0, 0x83, 1, 4);
    entry(&mut image, 30, 1, 0x0f, 20, 60);
    std::fs::write(&path, image).unwrap();
    let ctx = context(root.path(), SourceKind::Disk, &path, false).await;
    let error = storage::call(
        &ctx,
        "storage.partitions",
        json!({"source_id":"exhibit"}),
        &execution(),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("Cyclic EBR chain"));
}

#[tokio::test]
async fn registered_logical_image_exposes_native_lvm_volume_metadata() {
    let text = r#"vg_test {
 id = "vg-synthetic"
 extent_size = 8
 physical_volumes {
  pv0 {
   id = "0123456789ABCDEF0123456789ABCDEF"
   device = "/dev/synthetic"
   pe_start = 16
   pe_count = 16
  }
 }
 logical_volumes {
  lv_test {
   id = "lv-synthetic"
   status = ["READ", "WRITE", "VISIBLE"]
   flags = []
   creation_time = 1
   creation_host = "synthetic"
   segment_count = 1
   segment1 {
    start_extent = 0
    extent_count = 2
    type = "striped"
    stripe_count = 1
    stripes = ["pv0", 0]
   }
  }
 }
}
"#;
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("lvm.raw");
    let mut image = vec![0u8; 32 * 512];
    image[512..520].copy_from_slice(b"LABELONE");
    image[520..528].copy_from_slice(&1u64.to_le_bytes());
    image[532..536].copy_from_slice(&32u32.to_le_bytes());
    image[536..544].copy_from_slice(b"LVM2 001");
    image[544..576].copy_from_slice(b"0123456789ABCDEF0123456789ABCDEF");
    image[576..584].copy_from_slice(&(32u64 * 512).to_le_bytes());
    image[584..592].copy_from_slice(&8192u64.to_le_bytes());
    image[592..600].copy_from_slice(&8192u64.to_le_bytes());
    image[616..624].copy_from_slice(&2048u64.to_le_bytes());
    image[624..632].copy_from_slice(&4096u64.to_le_bytes());
    image[2052..2068].copy_from_slice(b" LVM2 x[5A%r0N*>");
    image[2068..2072].copy_from_slice(&1u32.to_le_bytes());
    image[2072..2080].copy_from_slice(&2048u64.to_le_bytes());
    image[2080..2088].copy_from_slice(&4096u64.to_le_bytes());
    image[2088..2096].copy_from_slice(&512u64.to_le_bytes());
    image[2096..2104].copy_from_slice(&(text.len() as u64).to_le_bytes());
    image[2560..2560 + text.len()].copy_from_slice(text.as_bytes());
    std::fs::write(&path, &image).unwrap();
    let ctx = context(root.path(), SourceKind::Logical, &path, false).await;
    let out = storage::call(
        &ctx,
        "storage.volumes",
        json!({"source_id":"exhibit"}),
        &execution(),
    )
    .await
    .unwrap();
    assert_eq!(out.data["kind"], "lvm2");
    assert_eq!(out.data["volume_group"]["name"], "vg_test");
    assert_eq!(out.data["volumes"][0]["name"], "lv_test");
    assert_eq!(out.data["volumes"][0]["size_bytes"], "8192");
    assert_eq!(std::fs::read(path).unwrap(), image);
}
