# Virtual filesystem (experimental)

The portable VFS models an immutable file tree, with paths, file sizes and ordered chunk references authenticated by the existing signed manifest. The Linux adapter exposes this tree as ordinary files through FUSE. It is intended for authorized data/assets, not arbitrary commercial games or executable streaming.

## Try the synthetic mount

On Linux with a working /dev/fuse and FUSE helper (fusermount3 or compatible), install stable Rust. Use a regular unprivileged account. Create a new empty private directory:

```sh
mkdir -m 700 fluxbyte-demo-mount
cargo run --features linux-fuse --bin fluxbyte-vfs -- demo fluxbyte-demo-mount
```

In a second terminal:

```sh
ls -l fluxbyte-demo-mount/assets
cat fluxbyte-demo-mount/assets/hello.txt
head -c 1 fluxbyte-demo-mount/assets/deferred.bin
fusermount3 -u fluxbyte-demo-mount
```

The fixture uses synthetic in-memory source data and an isolated temporary cache. Initially only the file index is fetched. Listing reports the 4 MiB deferred file's logical size without downloading it. Reading one byte fetches its complete overlapping 4 MiB chunk, which is hash-verified before use. Subsequent reads can reuse the verified cache or kernel page cache. The fixture is not a real network benchmark.

## Mount authorized content

```text
cargo run --features linux-fuse --bin fluxbyte-vfs -- mount MANIFEST SIG_HEX PUBKEY_HEX PACKAGE MIN_VERSION PRIVATE_CACHE INDEX_HASH MOUNTPOINT MAX_MISSING_BYTES [--prepare-startup] [HTTPS_ORIGIN ...]
```

All arguments are templates. Use independently trusted publisher key, package, version floor and expected file-index hash. The mount command accepts explicitly approved HTTPS origins; Rust callers can also provide independently authenticated PeerSource objects through Vfs::open. A cache-only mount is possible when required chunks already exist. Do not use a shared or concurrently written cache. The mountpoint must be an existing empty real directory separate from the cache. Unmount with the appropriate FUSE helper; no root privileges or public mount permissions are needed.

The schema-1 FileIndex JSON contains files with relative path and ordered chunks (hex BLAKE3 hashes). The serialized index itself is a startup chunk no larger than 1 MiB, present in the verified manifest. All referenced hashes must be in the same manifest; the index cannot reference itself. Paths have at most 16 components, each at most 128 ASCII characters, and 512 total bytes. Only ASCII letters, digits, dots, underscores and hyphens are permitted in each component. Absolute paths, empty components, dot/dot-dot, backslashes, duplicate paths and file/directory conflicts are rejected. Empty files are allowed. Max 4096 files, 16384 tree nodes, 4096 chunks per file; non-final chunks must be at least 64 KiB to bound range-read fanout. Individual chunks remain limited to 4 MiB. Reads are limited to 1 MiB per callback. The file size is derived from signed chunk sizes.

## Core startup preparation and read-ahead

By default opening a VFS still fetches only its authenticated file index. Add --prepare-startup to the Linux mount command to fetch the namespace's publisher-marked startup chunks before mounting. The index and these chunks share the same session missing-byte budget. Other manifest chunks not referenced by the virtual file tree are not warmed.

Portable Rust callers can use:

- Vfs::resolve(path): validated relative virtual path to inode (empty string is root).
- Vfs::prepare_startup(max_new_bytes): explicitly warm signed startup chunks referenced by the file tree.
- Vfs::range_ready(inode, offset, length): verify cached overlapping chunks without network access or budget changes.
- Vfs::prefetch_range(inode, offset, length, max_new_bytes): synchronously fetch a bounded logical range without assembling output, capped by both per-call allowance and remaining session budget.
- Vfs::remaining_bytes(): remaining allowance for newly stored payload.

Read-ahead is an explicit application hint, not predictive background streaming. A hint can fetch whole chunks larger than the requested range; the additional byte cap prevents exceeding the caller's allowance. Failed calls may leave completed verified chunks cached, with their bytes charged to the session. Readiness is a snapshot and never substitutes for verification during a read. Use these calls outside frame-critical threads. No changes to the signed schema or existing lazy read behavior.

For the optional Windows adapter, see [Windows WinFsp](windows-winfsp.md). Windows rejects case collisions and reserved names.

## Security and limitations

Read-only, owner-only, noexec, nosuid and nodev. No symlinks, special files, executable launch, game scanning or DRM/anti-cheat interference. Missing data can block reads; corruption or exhausted budget returns an error, never partial fabricated data. The adapter is intentionally serial at the filesystem callback level; chunks in one read can be retrieved concurrently. Page cache can reuse verified data. No background prefetch, writable save overlay, macOS mount, performance or universal mmap guarantee. Keep the application binary and writable state outside the mount. Real graphical application integration, cross-platform mounts, benchmarks and security audit are release gates.

CI runs portable unit tests and compiles the optional Linux adapter. The actual mount smoke test runs only if the Linux runner exposes a usable FUSE device and helper; a skip is not evidence of successful mounting.
