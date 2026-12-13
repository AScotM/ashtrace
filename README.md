# Ashtrace

Read-only Linux residual file forensics. Rust 1.100, edition 2024, GPL-3.0-only.

## Build

```sh
cargo build --release
cargo test
cargo clippy --all-targets
```

## Usage

```sh
sudo target/release/ashtrace scan
sudo target/release/ashtrace inspect 1 --json
sudo target/release/ashtrace audit --hash
sudo target/release/ashtrace watch --interval 5s --count 10 --json
sudo target/release/ashtrace baseline --output baseline.json
sudo target/release/ashtrace compare baseline.json
```

Scan and audit share a reporting engine. Watch JSON is newline-delimited. Baselines are create-only with mode 0600. The collector confirms regular files with zero link count using procfs metadata, deduplicates by device/inode and checks process start ticks before and after collection. Deleted mappings that cannot be verified are reported separately. Hashing is optional, capped at 128 MiB per object, and checks metadata before and after reading. Reading can affect access times; this is not a disk imaging tool.

## Limitations

Live procfs is not an atomic snapshot. Permission restrictions, descriptor reuse, process exits, inode reuse and namespace changes can affect results. Allocated bytes are an estimate from st_blocks, not reclaimable space (especially with shared extents or tmpfs). Mapping inspection is limited to deleted-marked mappings; map_files often requires elevated capabilities. A deleted executable can be a normal result of package updates. Baseline comparison is same-boot only and does not establish object continuity. No recovery or modification of target files is performed. Reports may contain sensitive paths and process metadata. The baseline writer is create-only, not atomic. No Cargo.lock is supplied; Cargo generates it. Compilation and tests have not been run in the authoring environment.
