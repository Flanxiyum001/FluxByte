//! Portable, immutable virtual file tree backed by independently verified chunks.
//! No host path resolution, executable loading, symlinks or write operations.
use crate::{Chunk, VerifiedManifest};
use std::sync::Arc;
use crate::delivery::{Cache, DeliveryError};
use crate::parallel::{Source, SourcePool};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use thiserror::Error;

pub const ROOT: u64 = 1;
pub const MAX_READ: usize = 1024 * 1024;
const MAX_INDEX: usize = 1024 * 1024;
const MAX_FILES: usize = 4096;
const MAX_NODES: usize = 16384;
const MAX_REFERENCES: usize = 4096;
const MIN_INTERIOR_CHUNK: u32 = 64 * 1024;

#[derive(Debug, Error)]
pub enum VfsError {
    #[error(transparent)]
    Delivery(#[from] DeliveryError),
    #[error("invalid file index: {0}")]
    Index(&'static str),
    #[error("virtual filesystem authorization withdrawn")]
    Revoked,
    #[error("node not found")]
    NotFound,
    #[error("not a directory")]
    NotDirectory,
    #[error("not a regular file")]
    NotFile,
    #[error("invalid or oversized read")]
    Range,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub path: String,
    pub chunks: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileIndex {
    pub schema: u32,
    pub files: Vec<FileEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeInfo {
    pub inode: u64,
    pub parent: u64,
    pub directory: bool,
    pub size: u64,
}

struct Extent {
    offset: u64,
    chunk: Chunk,
}

enum Kind {
    Directory(BTreeMap<String, u64>),
    File { size: u64, extents: Vec<Extent> },
}
struct Node {
    parent: u64,
    kind: Kind,
}
struct Tree {
    nodes: Vec<Node>,
}

fn components(path: &str) -> Result<Vec<&str>, VfsError> {
    if path.is_empty() || path.len() > 512 {
        return Err(VfsError::Index("invalid path length"));
    }
    let parts: Vec<_> = path.split('/').collect();
    if parts.len() > 16 || parts.iter().any(|p| {
        p.is_empty() || p.len() > 128 || *p == "." || *p == ".."
            || !p.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    }) {
        return Err(VfsError::Index("invalid relative path component"));
    }
    Ok(parts)
}

impl Tree {
    fn parse(bytes: &[u8], manifest: &VerifiedManifest, index_hash: &str) -> Result<Self, VfsError> {
        if bytes.len() > MAX_INDEX { return Err(VfsError::Index("index too large")); }
        let index: FileIndex = serde_json::from_slice(bytes).map_err(|_| VfsError::Index("invalid JSON"))?;
        if index.schema != 1 || index.files.is_empty() || index.files.len() > MAX_FILES {
            return Err(VfsError::Index("unsupported schema or file count"));
        }
        let chunks: HashMap<_, _> = manifest.plan().into_iter().map(|c| (c.hash.as_str(), c)).collect();
        let mut tree = Self { nodes: vec![Node { parent: ROOT, kind: Kind::Directory(BTreeMap::new()) }] };
        for file in index.files {
            let parts = components(&file.path)?;
            if file.chunks.len() > MAX_REFERENCES { return Err(VfsError::Index("too many chunks in file")); }
            let mut size = 0u64;
            let mut extents = Vec::new();
            let count = file.chunks.len();
            for (i, hash) in file.chunks.iter().enumerate() {
                if hash == index_hash { return Err(VfsError::Index("recursive index reference")); }
                let c = *chunks.get(hash.as_str()).ok_or(VfsError::Index("unsigned chunk reference"))?;
                if i + 1 < count && c.size < MIN_INTERIOR_CHUNK {
                    return Err(VfsError::Index("non-final chunks must be at least 64 KiB"));
                }
                extents.push(Extent { offset: size, chunk: c.clone() });
                size = size.checked_add(u64::from(c.size)).ok_or(VfsError::Range)?;
            }
            let mut parent = ROOT;
            for part in &parts[..parts.len()-1] {
                parent = match tree.lookup(parent, part) {
                    Ok(inode) if tree.info(inode)?.directory => inode,
                    Ok(_) => return Err(VfsError::Index("file and directory conflict")),
                    Err(VfsError::NotFound) => tree.insert(parent, part, Kind::Directory(BTreeMap::new()))?,
                    Err(e) => return Err(e),
                };
            }
            tree.insert(parent, parts[parts.len()-1], Kind::File { size, extents })?;
        }
        Ok(tree)
    }

    fn node(&self, inode: u64) -> Result<&Node, VfsError> {
        let i = usize::try_from(inode.checked_sub(1).ok_or(VfsError::NotFound)?).map_err(|_| VfsError::NotFound)?;
        self.nodes.get(i).ok_or(VfsError::NotFound)
    }
    fn insert(&mut self, parent: u64, name: &str, kind: Kind) -> Result<u64, VfsError> {
        if self.nodes.len() >= MAX_NODES { return Err(VfsError::Index("too many nodes")); }
        let inode = self.nodes.len() as u64 + 1;
        let node = self.nodes.get_mut((parent-1) as usize).ok_or(VfsError::NotFound)?;
        let Kind::Directory(children) = &mut node.kind else { return Err(VfsError::NotDirectory); };
        if children.contains_key(name) { return Err(VfsError::Index("duplicate or conflicting path")); }
        children.insert(name.to_owned(), inode);
        self.nodes.push(Node { parent, kind });
        Ok(inode)
    }
    fn lookup(&self, parent: u64, name: &str) -> Result<u64, VfsError> {
        let Kind::Directory(children) = &self.node(parent)?.kind else { return Err(VfsError::NotDirectory); };
        children.get(name).copied().ok_or(VfsError::NotFound)
    }
    fn info(&self, inode: u64) -> Result<NodeInfo, VfsError> {
        let node = self.node(inode)?;
        let (directory, size) = match &node.kind {
            Kind::Directory(_) => (true, 0),
            Kind::File { size, .. } => (false, *size),
        };
        Ok(NodeInfo { inode, parent: node.parent, directory, size })
    }
}

/// One VFS session owns writes to its private cache. Requests are serialized
/// by the adapter; chunks within a range can be fetched in parallel.
pub struct Vfs {
    tree: Tree,
    startup: Vec<Chunk>,
    cache: Cache,
    pool: SourcePool,
    remaining: u64,
    stored: u64,
    source_offset: usize,
    stop: Arc<dyn Fn()->bool + Send + Sync>,
}

impl Vfs {
    /// The expected index hash is supplied independently by the publisher.
    /// Mount preparation fetches only the index, never all file content.
    pub fn open(manifest: &VerifiedManifest, cache: Cache, sources: Vec<Source>,
        index_hash: &str, budget: u64, workers: usize) -> Result<Self, VfsError>
    {
        Self::open_observed(manifest,cache,sources,index_hash,budget,workers,Arc::new(||false))
    }
    pub fn open_observed(manifest:&VerifiedManifest,cache:Cache,sources:Vec<Source>,index_hash:&str,budget:u64,workers:usize,
        stop:Arc<dyn Fn()->bool+Send+Sync>)->Result<Self,VfsError>{
        if stop(){return Err(VfsError::Revoked);}
        let index = manifest.plan().into_iter().find(|c| c.hash == index_hash)
            .ok_or(VfsError::Index("index absent from signed manifest"))?;
        if !index.startup || index.size as usize > MAX_INDEX {
            return Err(VfsError::Index("index must be a bounded startup chunk"));
        }
        let pool = SourcePool::new(sources, workers)?;
        let outcome = pool.batch(&cache, std::slice::from_ref(index), budget, 0, stop.as_ref());
        if stop(){return Err(VfsError::Revoked);}
        if let Some(error) = outcome.error { return Err(error.into()); }
        let bytes = cache.read(index)?.ok_or(VfsError::Index("verified index unavailable"))?;
        let tree = Tree::parse(&bytes, manifest, index_hash)?;
        let stored = outcome.report.delivery.stored_bytes;
        // Only startup chunks actually referenced by this namespace are
        // eligible. Manifest ordering is stable and hashes are unique.
        let referenced: HashSet<&str> = tree.nodes.iter().flat_map(|node| {
            match &node.kind {
                Kind::File { extents, .. } => extents.as_slice(),
                Kind::Directory(_) => &[],
            }
        }).map(|e| e.chunk.hash.as_str()).collect();
        let startup = manifest.plan().into_iter()
            .filter(|c| c.startup && referenced.contains(c.hash.as_str()))
            .cloned().collect();
        Ok(Self { tree, startup, cache, pool, remaining: budget - stored, stored, source_offset: 1, stop })
    }
    pub fn check_access(&self)->Result<(),VfsError>{if (self.stop)(){Err(VfsError::Revoked)}else{Ok(())}}
    pub fn info(&self, inode: u64) -> Result<NodeInfo, VfsError> { self.check_access()?; self.tree.info(inode) }
    pub fn lookup(&self, parent: u64, name: &str) -> Result<u64, VfsError> { self.check_access()?; self.tree.lookup(parent, name) }
    pub fn children(&self, inode: u64) -> Result<Vec<(String, NodeInfo)>, VfsError> {
        self.check_access()?;
        let Kind::Directory(children) = &self.tree.node(inode)?.kind else { return Err(VfsError::NotDirectory); };
        children.iter().map(|(name, ino)| Ok((name.clone(), self.info(*ino)?))).collect()
    }
    pub fn stored_bytes(&self) -> u64 { self.stored }
    #[cfg(all(target_os = "linux", feature = "linux-fuse"))]
    pub(crate) fn cache_root(&self) -> &std::path::Path { self.cache.root() }

    /// Remaining session allowance for newly stored payload. Does not
    /// include wire overhead or previously cached data.
    pub fn remaining_bytes(&self) -> u64 { self.remaining }

    /// Resolve a validated virtual path without opening any host filesystem path.
    /// The empty string denotes the virtual root.
    pub fn resolve(&self, path: &str) -> Result<u64, VfsError> {
        self.check_access()?;
        if path.is_empty() { return Ok(ROOT); }
        let mut inode = ROOT;
        for part in components(path)? { inode = self.lookup(inode, part)?; }
        Ok(inode)
    }

    /// Warm only the file chunks marked startup by the signed publisher
    /// manifest. Explicit opt-in; open() stays metadata-only. The additional
    /// allowance cannot exceed the remaining session allowance.
    /// Returns newly stored bytes, excluding the already loaded index.
    pub fn prepare_startup(&mut self, max_new_bytes: u64) -> Result<u64, VfsError> {
        let chunks = self.startup.clone();
        self.ensure_chunks(&chunks, max_new_bytes)
    }

    fn spans(&self, inode: u64, offset: u64, length: usize) -> Result<(u64, Vec<(u64, Chunk)>), VfsError> {
        self.check_access()?;
        if length > MAX_READ { return Err(VfsError::Range); }
        let Kind::File { size, extents } = &self.tree.node(inode)?.kind else { return Err(VfsError::NotFile); };
        if offset >= *size || length == 0 { return Ok((offset, Vec::new())); }
        let end = offset.saturating_add(length as u64).min(*size);
        let first = extents.partition_point(|e| e.offset + u64::from(e.chunk.size) <= offset);
        let spans = extents[first..].iter().take_while(|e| e.offset < end)
            .map(|e| (e.offset, e.chunk.clone())).collect();
        Ok((end, spans))
    }

    fn unique(spans: &[(u64, Chunk)]) -> Vec<Chunk> {
        let mut seen = HashSet::new();
        spans.iter().filter(|(_,c)| seen.insert(c.hash.clone())).map(|(_,c)| c.clone()).collect()
    }

    fn ensure_chunks(&mut self, chunks: &[Chunk], max_new_bytes: u64) -> Result<u64, VfsError> {
        self.check_access()?;
        let mut allowance = self.remaining.min(max_new_bytes);
        let before = self.stored;
        for batch in chunks.chunks(self.pool.width()) {
            let outcome = self.pool.batch(&self.cache, batch, allowance, self.source_offset, self.stop.as_ref());
            self.source_offset = self.source_offset.wrapping_add(batch.len());
            let stored = outcome.report.delivery.stored_bytes;
            allowance -= stored;
            self.remaining -= stored;
            self.stored += stored;
            // Account for completed verified writes even on partial failure.
            self.check_access()?;
            if let Some(error) = outcome.error { return Err(error.into()); }
        }
        Ok(self.stored - before)
    }

    /// Cache-only range readiness. No network calls or budget changes.
    /// Whole overlapping chunks are reverified; EOF/empty ranges are ready.
    /// The result is a snapshot, not a guarantee against later disk failure.
    pub fn range_ready(&self, inode: u64, offset: u64, length: usize) -> Result<bool, VfsError> {
        let (_, spans) = self.spans(inode, offset, length)?;
        for chunk in Self::unique(&spans) {
            if self.cache.read(&chunk)?.is_none() { return Ok(false); }
        }
        Ok(true)
    }

    /// Explicit synchronous read-ahead hint. Fetch overlapping whole chunks
    /// (at most MAX_READ logical bytes per call) without assembling output.
    /// The caller supplies a separate per-call new-payload allowance.
    /// A failed call may leave verified chunks cached, charged to the session.
    /// No automatic speculation, thread or unbounded queue is created.
    pub fn prefetch_range(&mut self, inode: u64, offset: u64, length: usize,
        max_new_bytes: u64) -> Result<u64, VfsError>
    {
        let (_, spans) = self.spans(inode, offset, length)?;
        self.ensure_chunks(&Self::unique(&spans), max_new_bytes)
    }

    /// Read at most MAX_READ bytes. Fetch only overlapping whole chunks.
    /// Missing/corrupted chunks are fetched and verified; errors return no
    /// partial range or zero-filled substitutes. EOF is the only short read.
    pub fn read(&mut self, inode: u64, offset: u64, length: usize) -> Result<Vec<u8>, VfsError> {
        let (end, spans) = self.spans(inode, offset, length)?;
        self.ensure_chunks(&Self::unique(&spans), self.remaining)?;
        let mut data = Vec::with_capacity((end-offset) as usize);
        for (start, chunk) in spans {
            let bytes = self.cache.read(&chunk)?.ok_or_else(|| DeliveryError::Unavailable(chunk.hash.clone()))?;
            let from = offset.saturating_sub(start) as usize;
            let to = (end-start).min(u64::from(chunk.size)) as usize;
            data.extend_from_slice(&bytes[from..to]);
        }
        self.check_access()?;
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Manifest, delivery::ChunkSource};
    use ed25519_dalek::{Signer, SigningKey};
    use std::sync::{Arc, Mutex};

    struct Fixture { manifest: VerifiedManifest, hash: String, data: HashMap<String, Vec<u8>>, a: String, b: String }
    fn fixture(change: impl FnOnce(&mut FileIndex)) -> Fixture {
        fixture_with_startup(change, false)
    }
    fn fixture_with_startup(change: impl FnOnce(&mut FileIndex), startup_a: bool) -> Fixture {
        let a_data = vec![b'a'; 64*1024];
        let b_data = b"tail".to_vec();
        let a = blake3::hash(&a_data).to_hex().to_string();
        let b = blake3::hash(&b_data).to_hex().to_string();
        let mut index = FileIndex { schema: 1, files: vec![
            FileEntry { path: "assets/map.bin".into(), chunks: vec![a.clone(),b.clone()] },
            FileEntry { path: "assets/other.bin".into(), chunks: vec![b.clone()] },
            FileEntry { path: "empty.txt".into(), chunks: vec![] },
        ] };
        change(&mut index);
        let index_bytes = serde_json::to_vec(&index).unwrap();
        let hash = blake3::hash(&index_bytes).to_hex().to_string();
        let data: HashMap<_,_> = [(a.clone(),a_data),(b.clone(),b_data),(hash.clone(),index_bytes)].into_iter().collect();
        let chunks = data.iter().map(|(h,d)| Chunk { hash:h.clone(),size:d.len() as u32,startup:h==&hash || (startup_a && h==&a) }).collect();
        let key = SigningKey::from_bytes(&[42;32]);
        let bytes = serde_json::to_vec(&Manifest { schema:1,package:"vfs-fixture".into(),version:1,chunks }).unwrap();
        let mut msg = b"fluxbyte-manifest-v1\0".to_vec(); msg.extend_from_slice(&bytes);
        let manifest = VerifiedManifest::verify(&bytes,&key.sign(&msg),&key.verifying_key(),"vfs-fixture",1).unwrap();
        Fixture { manifest, hash, data, a, b }
    }
    struct Mock { data: HashMap<String,Vec<u8>>, log: Arc<Mutex<Vec<String>>>, corrupt: bool }
    impl ChunkSource for Mock {
        fn fetch(&self,c:&Chunk)->Result<Vec<u8>,DeliveryError> {
            self.log.lock().unwrap().push(c.hash.clone());
            if self.corrupt && !c.startup { return Ok(vec![0;c.size as usize]); }
            self.data.get(&c.hash).cloned().ok_or(DeliveryError::Response)
        }
    }
    fn open(f:&Fixture, cache:Cache, budget:u64, corrupt:bool, log:Arc<Mutex<Vec<String>>>)->Result<Vfs,VfsError> {
        Vfs::open(&f.manifest,cache,vec![Box::new(Mock {data:f.data.clone(),log,corrupt})],&f.hash,budget,4)
    }
    fn map(v:&Vfs)->u64 { v.lookup(v.lookup(ROOT,"assets").unwrap(),"map.bin").unwrap() }

    #[test]
    fn revoked_mount_denies_cached_reads_metadata_and_prefetch() {
        use std::sync::atomic::{AtomicBool,Ordering};
        let f=fixture(|_|{});let tmp=tempfile::tempdir().unwrap();
        let log=Arc::new(Mutex::new(Vec::new()));
        let denied=Arc::new(AtomicBool::new(false));let flag=denied.clone();
        let mut v=Vfs::open_observed(&f.manifest,Cache::open(tmp.path()).unwrap(),
            vec![Box::new(Mock{data:f.data.clone(),log:log.clone(),corrupt:false})],&f.hash,u64::MAX,1,
            Arc::new(move||flag.load(Ordering::Acquire))).unwrap();
        let ino=map(&v);
        assert_eq!(v.read(ino,65536,4).unwrap(),b"tail");
        let before=log.lock().unwrap().len();
        denied.store(true,Ordering::Release);
        assert!(matches!(v.read(ino,65536,4),Err(VfsError::Revoked)));
        assert!(matches!(v.info(ino),Err(VfsError::Revoked)));
        assert!(matches!(v.children(ROOT),Err(VfsError::Revoked)));
        assert!(matches!(v.prefetch_range(ino,0,4,100),Err(VfsError::Revoked)));
        assert!(matches!(v.range_ready(ino,65536,4),Err(VfsError::Revoked)));
        assert_eq!(log.lock().unwrap().len(),before);
    }
    #[test]
    fn metadata_does_not_fetch_file_data_and_tail_read_is_lazy() {
        let f=fixture(|_|{}); let tmp=tempfile::tempdir().unwrap();
        let log=Arc::new(Mutex::new(Vec::new()));
        let mut v=open(&f,Cache::open(tmp.path()).unwrap(),u64::MAX,false,log.clone()).unwrap();
        let ino=map(&v);
        assert_eq!(v.info(ino).unwrap().size,65540);
        assert_eq!(v.children(ROOT).unwrap().len(),2);
        assert_eq!(*log.lock().unwrap(),vec![f.hash.clone()]);
        assert_eq!(v.read(ino,65536,20).unwrap(),b"tail");
        assert_eq!(*log.lock().unwrap(),vec![f.hash.clone(),f.b.clone()]);
        assert!(!tmp.path().join(&f.a).exists());
        assert!(v.read(ino,u64::MAX,1).unwrap().is_empty());
        let empty=v.lookup(ROOT,"empty.txt").unwrap();
        assert!(v.read(empty,0,4).unwrap().is_empty());
    }
    #[test]
    fn cross_chunk_read_and_offline_reopen() {
        let f=fixture(|_|{}); let tmp=tempfile::tempdir().unwrap();
        let log=Arc::new(Mutex::new(Vec::new()));
        let mut v=open(&f,Cache::open(tmp.path()).unwrap(),u64::MAX,false,log.clone()).unwrap();
        let ino=map(&v);
        assert_eq!(v.read(ino,65534,5).unwrap(),b"aatai");
        assert_eq!(log.lock().unwrap().len(),3);
        let other=v.lookup(v.lookup(ROOT,"assets").unwrap(),"other.bin").unwrap();
        assert_eq!(v.read(other,0,4).unwrap(),b"tail");
        assert_eq!(log.lock().unwrap().len(),3);
        drop(v);
        let mut v=Vfs::open(&f.manifest,Cache::open(tmp.path()).unwrap(),vec![],&f.hash,0,1).unwrap();
        let ino=map(&v);
        assert_eq!(v.read(ino,65534,6).unwrap(),b"aatail");
        assert_eq!(v.stored_bytes(),0);
    }
    #[test]
    fn malformed_paths_and_conflicts_are_rejected() {
        for path in ["../outside","/absolute","a//b","a/./b","a/../b","a\\b","C:drive","assets","assets/other.bin"] {
            let f=fixture(|idx| idx.files[0].path=path.into());
            let tmp=tempfile::tempdir().unwrap();
            assert!(open(&f,Cache::open(tmp.path()).unwrap(),u64::MAX,false,Arc::new(Mutex::new(vec![]))).is_err(),"{path}");
        }
    }
    #[test]
    fn unsigned_reference_and_small_interior_chunks_rejected() {
        for variant in [0,1] {
            let f=fixture(|idx| if variant==0 {idx.files[0].chunks[0]="0".repeat(64)} else {idx.files[0].chunks.reverse()});
            let tmp=tempfile::tempdir().unwrap();
            assert!(open(&f,Cache::open(tmp.path()).unwrap(),u64::MAX,false,Arc::new(Mutex::new(vec![]))).is_err());
        }
    }
    #[test]
    fn corruption_returns_error_without_publishing_payload() {
        let f=fixture(|_|{}); let tmp=tempfile::tempdir().unwrap();
        let mut v=open(&f,Cache::open(tmp.path()).unwrap(),u64::MAX,true,Arc::new(Mutex::new(vec![]))).unwrap();
        let ino=map(&v);
        assert!(v.read(ino,65536,4).is_err());
        assert!(!tmp.path().join(&f.b).exists());
    }
    #[test]
    fn budget_is_shared_with_index_and_range_requests() {
        let f=fixture(|_|{}); let tmp=tempfile::tempdir().unwrap();
        let log=Arc::new(Mutex::new(Vec::new()));
        let budget=f.data[&f.hash].len() as u64+4;
        let mut v=open(&f,Cache::open(tmp.path()).unwrap(),budget,false,log.clone()).unwrap();
        let ino=map(&v);
        assert_eq!(v.read(ino,65536,4).unwrap(),b"tail");
        assert!(matches!(v.read(ino,0,1),Err(VfsError::Delivery(DeliveryError::Budget))));
        assert_eq!(v.stored_bytes(),budget);
        assert_eq!(log.lock().unwrap().len(),2);
    }
    #[test]
    fn oversized_reads_and_directory_reads_are_rejected() {
        let f=fixture(|_|{}); let tmp=tempfile::tempdir().unwrap();
        let mut v=open(&f,Cache::open(tmp.path()).unwrap(),u64::MAX,false,Arc::new(Mutex::new(vec![]))).unwrap();
        let ino=map(&v);
        assert!(matches!(v.read(ino,0,MAX_READ+1),Err(VfsError::Range)));
        assert!(matches!(v.read(ROOT,0,1),Err(VfsError::NotFile)));
        assert!(v.info(0).is_err());
    }
    #[test]
    fn explicit_startup_preparation_leaves_deferred_chunks_unfetched() {
        let f=fixture_with_startup(|_|{},true); let tmp=tempfile::tempdir().unwrap();
        let log=Arc::new(Mutex::new(vec![]));
        let mut v=open(&f,Cache::open(tmp.path()).unwrap(),u64::MAX,false,log.clone()).unwrap();
        assert_eq!(*log.lock().unwrap(),vec![f.hash.clone()]);
        assert_eq!(v.prepare_startup(65536).unwrap(),65536);
        assert_eq!(*log.lock().unwrap(),vec![f.hash.clone(),f.a.clone()]);
        assert_eq!(v.prepare_startup(0).unwrap(),0);
        let ino=map(&v);
        assert_eq!(v.read(ino,0,2).unwrap(),b"aa");
        assert!(!tmp.path().join(&f.b).exists());
    }
    #[test]
    fn range_readiness_is_cache_only_and_prefetch_reuses_verified_data() {
        let f=fixture(|_|{}); let tmp=tempfile::tempdir().unwrap();
        let log=Arc::new(Mutex::new(vec![]));
        let mut v=open(&f,Cache::open(tmp.path()).unwrap(),u64::MAX,false,log.clone()).unwrap();
        let ino=map(&v); let before=v.remaining_bytes();
        assert!(!v.range_ready(ino,65536,4).unwrap());
        assert_eq!(v.remaining_bytes(),before);
        assert_eq!(log.lock().unwrap().len(),1);
        assert_eq!(v.prefetch_range(ino,65536,1,4).unwrap(),4);
        assert!(v.range_ready(ino,65536,4).unwrap());
        assert_eq!(v.prefetch_range(ino,65536,4,0).unwrap(),0);
        assert_eq!(v.read(ino,65536,4).unwrap(),b"tail");
        assert_eq!(v.remaining_bytes(),before-4);
        assert_eq!(log.lock().unwrap().len(),2);
    }
    #[test]
    fn prefetch_respects_per_call_budget_and_accounts_partial_success() {
        let f=fixture(|_|{}); let tmp=tempfile::tempdir().unwrap();
        let log=Arc::new(Mutex::new(vec![]));
        let mut v=open(&f,Cache::open(tmp.path()).unwrap(),u64::MAX,false,log.clone()).unwrap();
        let ino=map(&v); let before=v.remaining_bytes();
        assert!(matches!(v.prefetch_range(ino,0,1,65535),Err(VfsError::Delivery(DeliveryError::Budget))));
        assert_eq!(log.lock().unwrap().len(),1);
        // First chunk can be fetched, but the tail exceeds this call's cap.
        assert!(matches!(v.prefetch_range(ino,65534,6,65536),Err(VfsError::Delivery(DeliveryError::Budget))));
        assert_eq!(v.remaining_bytes(),before-65536);
        assert!(v.range_ready(ino,0,1).unwrap());
        assert!(!v.range_ready(ino,65536,4).unwrap());
        assert_eq!(v.prefetch_range(ino,65534,6,4).unwrap(),4);
        assert_eq!(v.read(ino,65534,6).unwrap(),b"aatail");
    }
    #[test]
    fn readiness_rejects_corrupted_cache_and_prefetch_repairs_it() {
        let f=fixture(|_|{}); let tmp=tempfile::tempdir().unwrap();
        let mut v=open(&f,Cache::open(tmp.path()).unwrap(),u64::MAX,false,Arc::new(Mutex::new(vec![]))).unwrap();
        let ino=map(&v);
        v.prefetch_range(ino,65536,4,4).unwrap();
        std::fs::write(tmp.path().join(&f.b),b"fail").unwrap();
        assert!(!v.range_ready(ino,65536,4).unwrap());
        assert_eq!(v.prefetch_range(ino,65536,4,4).unwrap(),4);
        assert_eq!(v.read(ino,65536,4).unwrap(),b"tail");
    }
    #[test]
    fn virtual_resolution_and_range_boundaries() {
        let f=fixture(|_|{}); let tmp=tempfile::tempdir().unwrap();
        let log=Arc::new(Mutex::new(vec![]));
        let mut v=open(&f,Cache::open(tmp.path()).unwrap(),u64::MAX,false,log.clone()).unwrap();
        let ino=v.resolve("assets/map.bin").unwrap();
        assert_eq!(ino,map(&v));
        assert_eq!(v.resolve("").unwrap(),ROOT);
        assert!(v.resolve("../secret").is_err());
        assert!(v.resolve("assets/map.bin/child").is_err());
        assert!(v.range_ready(ino,u64::MAX,1).unwrap());
        assert_eq!(v.prefetch_range(ino,0,0,0).unwrap(),0);
        assert!(v.prefetch_range(ino,0,MAX_READ+1,u64::MAX).is_err());
        assert!(v.range_ready(ROOT,0,1).is_err());
        assert_eq!(log.lock().unwrap().len(),1);
    }

}
