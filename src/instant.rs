//! Publisher-integrated progressive asset loading. No process injection,
//! executable loading, filesystem mounting, or arbitrary path access.
use crate::{valid_hash, verify_chunk, Chunk, VerifiedManifest};
use crate::delivery::{deliver, Cache, ChunkSource, DeliveryError, Selection, MAX_SOURCES, ATTEMPTS_PER_SOURCE};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use thiserror::Error;

const MAX_INDEX: usize = 1024 * 1024;
const MAX_ASSETS: usize = 4096;
const MAX_ASSET_CHUNKS: usize = 256;
const MAX_ASSET_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PENDING: usize = 1024;

#[derive(Debug, Error)]
pub enum InstantError {
    #[error(transparent)]
    Delivery(#[from] DeliveryError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("invalid asset index: {0}")]
    Index(&'static str),
    #[error("unknown asset")]
    Unknown,
    #[error("asset demand queue full; retry later")]
    QueueFull,
    #[error("background delivery stopped or failed")]
    Background,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetEntry {
    pub id: String,
    pub startup: bool,
    pub chunks: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetIndex {
    pub schema: u32,
    pub assets: Vec<AssetEntry>,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 96
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

struct Asset {
    startup: bool,
    chunks: Vec<Chunk>,
    bytes: usize,
}

struct Catalog {
    assets: HashMap<String, Asset>,
    cache: Arc<Cache>,
}

impl Catalog {
    fn load(manifest: &VerifiedManifest, cache: Arc<Cache>, index_hash: &str) -> Result<Self, InstantError> {
        let chunks: HashMap<_, _> = manifest.plan().into_iter().map(|c| (c.hash.as_str(), c)).collect();
        let index = chunks.get(index_hash).ok_or(InstantError::Index("index absent from signed manifest"))?;
        if !index.startup || index.size as usize > MAX_INDEX {
            return Err(InstantError::Index("index must be a bounded startup chunk"));
        }
        // The exact index bytes are authenticated by the signed chunk hash.
        let bytes = cache.read(index)?.ok_or(InstantError::Index("index not cached"))?;
        let data: AssetIndex = serde_json::from_slice(&bytes).map_err(|_| InstantError::Index("invalid JSON"))?;
        if data.schema != 1 || data.assets.is_empty() || data.assets.len() > MAX_ASSETS {
            return Err(InstantError::Index("unsupported schema or asset count"));
        }
        let mut assets = HashMap::new();
        for entry in data.assets {
            if !valid_id(&entry.id) || entry.chunks.is_empty() || entry.chunks.len() > MAX_ASSET_CHUNKS {
                return Err(InstantError::Index("invalid asset ID or chunk count"));
            }
            let mut asset = Asset { startup: entry.startup, chunks: Vec::new(), bytes: 0 };
            for hash in entry.chunks {
                if !valid_hash(&hash) || hash == index_hash {
                    return Err(InstantError::Index("invalid or recursive chunk reference"));
                }
                let chunk = chunks.get(hash.as_str()).ok_or(InstantError::Index("unsigned chunk reference"))?;
                if asset.startup && !chunk.startup {
                    return Err(InstantError::Index("startup asset references deferred chunk"));
                }
                asset.bytes += chunk.size as usize;
                if asset.bytes as u64 > MAX_ASSET_BYTES {
                    return Err(InstantError::Index("asset size limit exceeded"));
                }
                asset.chunks.push((*chunk).clone());
            }
            if assets.insert(entry.id, asset).is_some() {
                return Err(InstantError::Index("duplicate asset ID"));
            }
        }
        if !assets.values().any(|a| a.startup) {
            return Err(InstantError::Index("no startup asset"));
        }
        Ok(Self { assets, cache })
    }

    fn read(&self, id: &str) -> Result<(Option<Vec<u8>>, Vec<String>), InstantError> {
        let asset = self.assets.get(id).ok_or(InstantError::Unknown)?;
        let mut missing = Vec::new();
        // First pass avoids allocating a large partial asset when it is missing.
        for chunk in &asset.chunks {
            if self.cache.read(chunk)?.is_none() {
                missing.push(chunk.hash.clone());
            }
        }
        if !missing.is_empty() { return Ok((None, missing)); }
        let mut bytes = Vec::with_capacity(asset.bytes);
        for chunk in &asset.chunks {
            match self.cache.read(chunk)? {
                Some(data) => bytes.extend_from_slice(&data),
                None => return Ok((None, vec![chunk.hash.clone()])),
            }
        }
        Ok((Some(bytes), Vec::new()))
    }
}

/// State describes delivery, not game execution or frame rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase { Running, Complete, Failed, Stopped }

#[derive(Clone, Debug)]
pub struct Progress {
    pub phase: Phase,
    pub verified_bytes: u64,
    pub stored_bytes: u64,
    pub total_bytes: u64,
    pub error: Option<String>,
}

struct Shared {
    progress: Progress,
    pending: VecDeque<String>,
    stop: bool,
}

type Source = Box<dyn ChunkSource + Send>;

/// A verified startup subset. The host application may start rendering from
/// this state before launching the background delivery worker.
pub struct Prepared {
    catalog: Catalog,
    remaining: Vec<Chunk>,
    sources: Vec<Source>,
    progress: Progress,
    budget: u64,
}

impl Prepared {
    /// The caller selects the expected index hash from trusted publisher
    /// metadata. A signed manifest plus the hashed index binds every asset to
    /// its content, order, length and startup classification.
    pub fn prepare(manifest: &VerifiedManifest, cache: Cache, sources: Vec<Source>,
        index_hash: &str, max_missing_bytes: u64) -> Result<Self, InstantError>
    {
        if !manifest.plan().iter().any(|c| c.hash == index_hash && c.startup && c.size as usize <= MAX_INDEX) {
            return Err(InstantError::Index("missing bounded startup index"));
        }
        let refs: Vec<&dyn ChunkSource> = sources.iter().map(|s| s.as_ref() as &dyn ChunkSource).collect();
        let report = deliver(manifest, &cache, &refs, Selection::Startup, max_missing_bytes)?;
        let catalog = Catalog::load(manifest, Arc::new(cache), index_hash)?;
        let remaining = manifest.plan().into_iter().filter(|c| !c.startup).cloned().collect();
        Ok(Self { catalog, remaining, sources, budget: max_missing_bytes,
            progress: Progress { phase: Phase::Running, verified_bytes: report.verified_bytes,
                stored_bytes: report.stored_bytes, total_bytes: manifest.total_bytes(), error: None } })
    }

    pub fn progress(&self) -> Progress { self.progress.clone() }

    /// Only startup assets are exposed before background delivery is started.
    pub fn startup_asset(&self, id: &str) -> Result<Vec<u8>, InstantError> {
        let asset = self.catalog.assets.get(id).ok_or(InstantError::Unknown)?;
        if !asset.startup { return Err(InstantError::Index("asset is not startup content")); }
        self.catalog.read(id)?.0.ok_or(InstantError::Index("startup asset unavailable"))
    }

    pub fn start(self) -> Result<Session, InstantError> {
        let shared = Arc::new(Mutex::new(Shared { progress: self.progress, pending: VecDeque::new(), stop: false }));
        let state = Arc::clone(&shared);
        let cache = Arc::clone(&self.catalog.cache);
        let chunks = self.remaining;
        let sources = self.sources;
        let budget = self.budget;
        let worker = thread::Builder::new().name("fluxbyte-instant".into()).spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_worker(&state, &cache, chunks, &sources, budget)
            }));
            let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
            match result {
                Ok(Ok(())) => s.progress.phase = if s.stop { Phase::Stopped } else { Phase::Complete },
                Ok(Err(e)) => { s.progress.phase = Phase::Failed; s.progress.error = Some(e.to_string()); }
                Err(_) => { s.progress.phase = Phase::Failed; s.progress.error = Some("delivery worker panicked".into()); }
            }
        })?;
        Ok(Session { catalog: self.catalog, shared, worker: Some(worker) })
    }
}

fn run_worker(state: &Mutex<Shared>, cache: &Cache, chunks: Vec<Chunk>, sources: &[Source], budget: u64)
    -> Result<(), DeliveryError>
{
    if sources.len() > MAX_SOURCES { return Err(DeliveryError::SourceCount); }
    let mut remaining: HashMap<_, _> = chunks.iter().map(|c| (c.hash.clone(), c.clone())).collect();
    let mut order: VecDeque<_> = chunks.into_iter().map(|c| c.hash).collect();
    loop {
        let selected = {
            let mut s = state.lock().unwrap();
            if s.stop { return Ok(()); }
            let mut next = None;
            while let Some(hash) = s.pending.pop_front() {
                if remaining.contains_key(&hash) { next = Some(hash); break; }
            }
            if next.is_none() {
                while let Some(hash) = order.pop_front() {
                    if remaining.contains_key(&hash) { next = Some(hash); break; }
                }
            }
            next
        };
        let Some(hash) = selected else { return Ok(()); };
        let chunk = remaining.remove(&hash).expect("selected remaining chunk");
        let size = u64::from(chunk.size);
        let mut stored = 0;
        if cache.read(&chunk)?.is_none() {
            if size > budget.saturating_sub(state.lock().unwrap().progress.stored_bytes) {
                return Err(DeliveryError::Budget);
            }
            let mut verified = None;
            'sources: for source in sources {
                for _ in 0..ATTEMPTS_PER_SOURCE {
                    if state.lock().unwrap().stop { return Ok(()); }
                    if let Ok(bytes) = source.fetch(&chunk) {
                        if verify_chunk(&chunk, &bytes).is_ok() {
                            verified = Some(bytes);
                            break 'sources;
                        }
                    }
                }
            }
            let bytes = verified.ok_or_else(|| DeliveryError::Unavailable(chunk.hash.clone()))?;
            cache.store(&chunk, &bytes)?;
            stored = size;
        }
        let mut s = state.lock().unwrap();
        s.progress.verified_bytes += size;
        s.progress.stored_bytes += stored;
    }
}

pub struct Session {
    catalog: Catalog,
    shared: Arc<Mutex<Shared>>,
    worker: Option<JoinHandle<()>>,
}

impl Session {
    pub fn progress(&self) -> Progress { self.shared.lock().unwrap().progress.clone() }

    /// Returns None while missing data is queued ahead of normal background work in the next-chunk
    /// scheduler. No network operation occurs on the caller's thread. Local
    /// reads/hash verification are synchronous; do not call with large assets
    /// from a frame-critical thread. Never returns partial or unverified bytes.
    pub fn read_asset(&self, id: &str) -> Result<Option<Vec<u8>>, InstantError> {
        let (ready, missing) = self.catalog.read(id)?;
        if ready.is_some() { return Ok(ready); }
        let mut s = self.shared.lock().unwrap();
        if s.progress.phase != Phase::Running || s.stop {
            // A final chunk may have arrived between the first cache read
            // and the progress lock. Recheck before reporting terminal failure.
            drop(s);
            return self.catalog.read(id)?.0.map(Some).ok_or(InstantError::Background);
        }
        let existing: HashSet<_> = s.pending.iter().cloned().collect();
        let needed: HashSet<_> = missing.iter().filter(|h| !existing.contains(*h)).cloned().collect();
        if needed.len() > MAX_PENDING.saturating_sub(s.pending.len()) {
            return Err(InstantError::QueueFull);
        }
        let mut added = existing;
        for hash in missing {
            if added.insert(hash.clone()) { s.pending.push_back(hash); }
        }
        Ok(None)
    }

    /// Signals cancellation between source attempts/chunks. Joining can wait
    /// for the current bounded source operation; custom sources must honor
    /// their own timeouts. Verified cache entries survive cancellation.
    pub fn cancel(&self) { self.shared.lock().unwrap().stop = true; }

    pub fn wait(&mut self) -> Progress {
        if let Some(worker) = self.worker.take() { let _ = worker.join(); }
        self.progress()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.cancel();
        let _ = self.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Manifest;
    use ed25519_dalek::{Signer, SigningKey};
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::time::Duration;

    fn chunk(data: &[u8], startup: bool) -> Chunk {
        Chunk { hash: blake3::hash(data).to_hex().to_string(), size: data.len() as u32, startup }
    }

    struct Fixture { manifest: VerifiedManifest, index: String, data: HashMap<String, Vec<u8>> }
    fn fixture(change: impl FnOnce(&mut AssetIndex)) -> Fixture {
        let boot = chunk(b"boot", true);
        let a = chunk(b"alpha", false);
        let b = chunk(b"bravo", false);
        let mut index = AssetIndex { schema: 1, assets: vec![
            AssetEntry { id: "boot".into(), startup: true, chunks: vec![boot.hash.clone()] },
            AssetEntry { id: "a".into(), startup: false, chunks: vec![a.hash.clone()] },
            AssetEntry { id: "b".into(), startup: false, chunks: vec![b.hash.clone(), a.hash.clone()] },
        ] };
        change(&mut index);
        let bytes = serde_json::to_vec(&index).unwrap();
        let idx = chunk(&bytes, true);
        let data = [(boot.hash.clone(), b"boot".to_vec()), (a.hash.clone(), b"alpha".to_vec()),
            (b.hash.clone(), b"bravo".to_vec()), (idx.hash.clone(), bytes)].into_iter().collect();
        let manifest = Manifest { schema: 1, package: "fixture".into(), version: 1, chunks: vec![a,b,idx.clone(),boot] };
        let key = SigningKey::from_bytes(&[42;32]); // fixture only
        let bytes = serde_json::to_vec(&manifest).unwrap();
        let mut msg = b"fluxbyte-manifest-v1\0".to_vec(); msg.extend_from_slice(&bytes);
        Fixture { manifest: VerifiedManifest::verify(&bytes, &key.sign(&msg), &key.verifying_key(), "fixture", 1).unwrap(),
            index: idx.hash, data }
    }
    struct Mock { data: HashMap<String, Vec<u8>>, corrupt_deferred: bool }
    impl ChunkSource for Mock {
        fn fetch(&self, c: &Chunk) -> Result<Vec<u8>, DeliveryError> {
            if self.corrupt_deferred && !c.startup { return Ok(vec![0; c.size as usize]); }
            self.data.get(&c.hash).cloned().ok_or(DeliveryError::Response)
        }
    }
    fn prepare(f: Fixture, cache: Cache, budget: u64, corrupt: bool) -> Result<Prepared, InstantError> {
        Prepared::prepare(&f.manifest, cache, vec![Box::new(Mock { data: f.data, corrupt_deferred: corrupt })], &f.index, budget)
    }

    #[test]
    fn startup_before_deferred_and_ordered_multichunk_asset() {
        let tmp = tempfile::tempdir().unwrap();
        let f = fixture(|_| {});
        let p = prepare(f, Cache::open(tmp.path()).unwrap(), u64::MAX, false).unwrap();
        assert_eq!(p.startup_asset("boot").unwrap(), b"boot");
        assert!(p.startup_asset("b").is_err());
        assert!(p.progress().verified_bytes < p.progress().total_bytes);
        let mut s = p.start().unwrap();
        assert_eq!(s.wait().phase, Phase::Complete);
        assert_eq!(s.read_asset("b").unwrap().unwrap(), b"bravoalpha");
        assert_eq!(s.progress().verified_bytes, s.progress().total_bytes);
        assert!(matches!(s.read_asset("../secret"), Err(InstantError::Unknown)));
    }

    #[test]
    fn rejects_unsigned_reference_duplicate_id_and_bad_startup() {
        for variant in 0..4 {
            let f = fixture(|idx| match variant {
                0 => idx.assets[1].chunks = vec!["0".repeat(64)],
                1 => idx.assets[1].id = "boot".into(),
                2 => idx.assets[1].startup = true,
                _ => idx.assets[1].id = "../secret".into(),
            });
            let tmp = tempfile::tempdir().unwrap();
            assert!(prepare(f, Cache::open(tmp.path()).unwrap(), u64::MAX, false).is_err());
        }
    }

    #[test]
    fn failure_never_exposes_corrupt_asset_and_startup_stays_readable() {
        let tmp = tempfile::tempdir().unwrap();
        let p = prepare(fixture(|_| {}), Cache::open(tmp.path()).unwrap(), u64::MAX, true).unwrap();
        let mut s = p.start().unwrap();
        assert_eq!(s.wait().phase, Phase::Failed);
        assert!(s.read_asset("a").is_err());
        assert_eq!(s.read_asset("boot").unwrap().unwrap(), b"boot");
    }

    #[test]
    fn budget_applies_across_startup_and_background() {
        let tmp = tempfile::tempdir().unwrap();
        let f = fixture(|_| {});
        let budget = f.manifest.startup_bytes();
        let p = prepare(f, Cache::open(tmp.path()).unwrap(), budget, false).unwrap();
        let mut s = p.start().unwrap();
        assert_eq!(s.wait().phase, Phase::Failed);
        assert_eq!(s.progress().stored_bytes, budget);
    }

    #[test]
    fn pending_asset_returns_without_waiting_for_network() {
        struct Gate { data: HashMap<String, Vec<u8>>, entered: Sender<()>, release: Receiver<()> }
        impl ChunkSource for Gate {
            fn fetch(&self, c: &Chunk) -> Result<Vec<u8>, DeliveryError> {
                if !c.startup {
                    self.entered.send(()).map_err(|_| DeliveryError::Response)?;
                    self.release.recv_timeout(Duration::from_secs(5)).map_err(|_| DeliveryError::Response)?;
                }
                self.data.get(&c.hash).cloned().ok_or(DeliveryError::Response)
            }
        }
        let f = fixture(|_| {});
        let tmp = tempfile::tempdir().unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let p = Prepared::prepare(&f.manifest, Cache::open(tmp.path()).unwrap(),
            vec![Box::new(Gate { data: f.data, entered: entered_tx, release: release_rx })], &f.index, u64::MAX).unwrap();
        let mut s = p.start().unwrap();
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let pending = s.read_asset("b");
        s.cancel();
        release_tx.send(()).unwrap();
        assert!(pending.unwrap().is_none());
        assert_eq!(s.wait().phase, Phase::Stopped);
        assert_eq!(s.read_asset("boot").unwrap().unwrap(), b"boot");
    }

    #[test]
    fn fully_cached_restart_needs_no_source() {
        let tmp = tempfile::tempdir().unwrap();
        let f = fixture(|_| {});
        let p = prepare(fixture(|_| {}), Cache::open(tmp.path()).unwrap(), u64::MAX, false).unwrap();
        assert_eq!(p.start().unwrap().wait().phase, Phase::Complete);
        let p = Prepared::prepare(&f.manifest, Cache::open(tmp.path()).unwrap(), vec![], &f.index, 0).unwrap();
        let mut s = p.start().unwrap();
        assert_eq!(s.wait().phase, Phase::Complete);
        assert_eq!(s.progress().stored_bytes, 0);
    }
}
