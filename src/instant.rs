//! Publisher-integrated progressive asset loading. No process injection,
//! executable loading, filesystem mounting, or arbitrary path access.
use crate::{valid_hash, Chunk, VerifiedManifest};
use crate::delivery::{Cache, DeliveryError, Selection};
use crate::parallel::{Source, SourcePool, DEFAULT_WORKERS};
use crate::predict::Predictor;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use thiserror::Error;
use std::time::{Duration, Instant};

const MAX_INDEX: usize = 1024 * 1024;
const MAX_ASSETS: usize = 4096;
const MAX_ASSET_CHUNKS: usize = 256;
const MAX_ASSET_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PENDING: usize = 1024;
const MAX_PREDICTED: usize = 256;
pub const MAX_PREDICTION_BYTES: u64 = 64 * 1024 * 1024;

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
    #[error("prediction is disabled or its allowance is invalid")]
    Prediction,
    #[error("background delivery stopped or failed")]
    Background,
    #[error("invalid adaptive bandwidth settings")]
    Bandwidth,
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

/// Optional background concurrency controller. This regulates scheduling,
/// not physical link throughput; demand always gets first priority.
#[derive(Debug, Clone, Copy)]
struct Adaptive {
    width: usize,
    max_width: usize,
    target: Duration,
}
impl Adaptive {
    fn new(max_width: usize, target: Duration) -> Self {
        Self { width: 1, max_width, target }
    }
    fn observe(&mut self, elapsed: Duration, demand: bool) {
        if demand || elapsed > self.target {
            self.width = (self.width / 2).max(1);
        } else {
            self.width = (self.width + 1).min(self.max_width);
        }
    }
}

struct Shared {
    adaptive: Option<Adaptive>,
    prediction: Option<Prediction>,
    progress: Progress,
    pending: VecDeque<String>,
    stop: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PredictionStats {
    pub learned_edges: usize,
    pub queued_chunks: usize,
    /// Conservative logical bytes selected by prediction, including cache hits.
    /// This is not wire traffic, downloaded bytes or a prediction accuracy metric.
    pub prioritized_bytes: u64,
    pub priority_limit: u64,
}

struct Prediction {
    model: Predictor,
    queue: VecDeque<String>,
    limit: u64,
    selected: u64,
}

impl Prediction {
    fn new(limit: u64) -> Self {
        Self { model: Predictor::default(), queue: VecDeque::new(), limit, selected: 0 }
    }
    fn observe(&mut self, catalog: &Catalog, id: &str) {
        if let Some(next) = self.model.observe(id) {
            self.queue.clear(); // discard stale guesses after a new access
            let mut seen = HashSet::new();
            for asset in next.iter().filter_map(|id| catalog.assets.get(id)) {
                for c in &asset.chunks {
                    if !c.startup && seen.insert(c.hash.clone()) && self.queue.len() < MAX_PREDICTED {
                        self.queue.push_back(c.hash.clone());
                    }
                }
            }
        }
    }
    fn take(&mut self, remaining: &HashMap<String,Chunk>, allowance: u64) -> Option<String> {
        while let Some(hash) = self.queue.pop_front() {
            if let Some(c) = remaining.get(&hash) {
                let bytes = u64::from(c.size);
                if bytes <= self.limit.saturating_sub(self.selected) && bytes <= allowance {
                    self.selected += bytes;
                    return Some(hash);
                }
            }
        }
        None
    }
    fn stats(&self) -> PredictionStats {
        PredictionStats { learned_edges:self.model.len(), queued_chunks:self.queue.len(),
            prioritized_bytes:self.selected, priority_limit:self.limit }
    }
}


/// A verified startup subset. The host application may start rendering from
/// this state before launching the background delivery worker.
pub struct Prepared {
    adaptive: Option<Adaptive>,
    catalog: Catalog,
    prediction: Option<Prediction>,
    remaining: Vec<Chunk>,
    pool: SourcePool,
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
        Self::prepare_with_workers(manifest, cache, sources, index_hash, max_missing_bytes, DEFAULT_WORKERS)
    }

    pub fn prepare_with_workers(manifest: &VerifiedManifest, cache: Cache, sources: Vec<Source>,
        index_hash: &str, max_missing_bytes: u64, workers: usize) -> Result<Self, InstantError>
    {
        if !manifest.plan().iter().any(|c| c.hash == index_hash && c.startup && c.size as usize <= MAX_INDEX) {
            return Err(InstantError::Index("missing bounded startup index"));
        }
        let mut pool = SourcePool::new(sources, workers)?;
        let report = pool.deliver(manifest, &cache, Selection::Startup, max_missing_bytes)?.delivery;
        let catalog = Catalog::load(manifest, Arc::new(cache), index_hash)?;
        let remaining = manifest.plan().into_iter().filter(|c| !c.startup).cloned().collect();
        Ok(Self { catalog, prediction: None, adaptive: None, remaining, pool, budget: max_missing_bytes,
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

    /// Explicit opt-in. A new configuration resets local prediction history.
    /// This limits reordered logical bytes, not total background downloads.
    pub fn enable_prediction(&mut self, priority_bytes:u64) -> Result<(),InstantError> {
        if !(1..=MAX_PREDICTION_BYTES).contains(&priority_bytes) { return Err(InstantError::Prediction); }
        self.prediction = Some(Prediction::new(priority_bytes));
        Ok(())
    }

    /// Publisher-supplied hint between known, authenticated logical asset IDs.
    pub fn seed_transition(&mut self, from:&str, to:&str) -> Result<(),InstantError> {
        if !self.catalog.assets.contains_key(from) || !self.catalog.assets.contains_key(to) {
            return Err(InstantError::Unknown);
        }
        self.prediction.as_mut().ok_or(InstantError::Prediction)?.model.seed(from,to);
        Ok(())
    }

    /// Record the initial asset before background scheduling starts.
    pub fn observe_asset(&mut self, id:&str) -> Result<(),InstantError> {
        if !self.catalog.assets.contains_key(id) { return Err(InstantError::Unknown); }
        self.prediction.as_mut().ok_or(InstantError::Prediction)?.observe(&self.catalog,id);
        Ok(())
    }

    /// Opt-in adaptive background concurrency. Target is the desired maximum
    /// batch duration (not a hard timeout or a wire-rate limit). Startup is
    /// already complete; the worker never exceeds the configured source pool.
    pub fn enable_adaptive_bandwidth(&mut self, target: Duration) -> Result<(), InstantError> {
        if target < Duration::from_millis(10) || target > Duration::from_secs(60) {
            return Err(InstantError::Bandwidth);
        }
        self.adaptive = Some(Adaptive::new(self.pool.width(), target));
        Ok(())
    }

    pub fn start(self) -> Result<Session, InstantError> {
        let shared = Arc::new(Mutex::new(Shared { adaptive: self.adaptive, prediction: self.prediction, progress: self.progress, pending: VecDeque::new(), stop: false }));
        let state = Arc::clone(&shared);
        let cache = Arc::clone(&self.catalog.cache);
        let chunks = self.remaining;
        let pool = self.pool;
        let budget = self.budget;
        let worker = thread::Builder::new().name("fluxbyte-instant".into()).spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_worker(&state, &cache, chunks, &pool, budget)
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

fn run_worker(state: &Mutex<Shared>, cache: &Cache, chunks: Vec<Chunk>, pool: &SourcePool, budget: u64)
    -> Result<(), DeliveryError>
{
    let mut remaining: HashMap<_, _> = chunks.iter().map(|c| (c.hash.clone(), c.clone())).collect();
    let mut order: VecDeque<_> = chunks.into_iter().map(|c| c.hash).collect();
    let mut offset = 0usize;
    loop {
        let (batch, allowance, had_demand) = {
            let mut s = state.lock().unwrap();
            if s.stop { return Ok(()); }
            let mut batch: Vec<Chunk> = Vec::new();
            let allowance = budget.saturating_sub(s.progress.stored_bytes);
            // Conservatively reserve logical sizes of already selected chunks
            // when prioritizing guesses. Actual cache-aware budget remains in batch().
            let mut selected_bytes = 0u64;
            let had_demand = s.pending.iter().any(|hash| remaining.contains_key(hash));
            let width = s.adaptive.map_or(pool.width(), |a| if had_demand { 1 } else { a.width });
            while batch.len() < width {
                let next = loop {
                    if let Some(hash) = s.pending.pop_front() {
                        if remaining.contains_key(&hash) { break Some(hash); }
                    } else {
                        if let Some(hash) = s.prediction.as_mut().and_then(|p|
                            p.take(&remaining, allowance.saturating_sub(selected_bytes))) {
                            break Some(hash);
                        }
                        break loop {
                            match order.pop_front() {
                                Some(hash) if remaining.contains_key(&hash) => break Some(hash),
                                Some(_) => continue,
                                None => break None,
                            }
                        };
                    }
                };
                match next {
                    Some(hash) => {
                        let c = remaining.remove(&hash).expect("selected remaining chunk");
                        selected_bytes += u64::from(c.size);
                        batch.push(c);
                    }
                    None => break,
                }
            }
            (batch, allowance, had_demand)
        };
        if batch.is_empty() { return Ok(()); }
        let started = Instant::now();
        let outcome = pool.batch(cache, &batch, allowance, offset, &|| state.lock().unwrap().stop);
        offset = offset.wrapping_add(batch.len());
        let mut s = state.lock().unwrap();
        let demand = had_demand || s.pending.iter().any(|hash| remaining.contains_key(hash));
        if outcome.report.delivery.stored_bytes != 0 || demand {
            if let Some(a) = s.adaptive.as_mut() { a.observe(started.elapsed(), demand); }
        }
        s.progress.verified_bytes += outcome.report.delivery.verified_bytes;
        s.progress.stored_bytes += outcome.report.delivery.stored_bytes;
        if let Some(error) = outcome.error { return Err(error); }
    }
}

pub struct Session {
    catalog: Catalog,
    shared: Arc<Mutex<Shared>>,
    worker: Option<JoinHandle<()>>,
}

impl Session {
    pub fn progress(&self) -> Progress { self.shared.lock().unwrap().progress.clone() }
    /// Current effective background concurrency, if adaptive mode is enabled.
    pub fn adaptive_width(&self) -> Option<usize> {
        self.shared.lock().unwrap().adaptive.map(|a| a.width)
    }
    pub fn prediction_stats(&self) -> Option<PredictionStats> {
        self.shared.lock().unwrap().prediction.as_ref().map(Prediction::stats)
    }
    /// Clear guesses and stop learning without affecting ordinary delivery.
    pub fn disable_prediction(&self) { self.shared.lock().unwrap().prediction = None; }

    /// Returns None while missing data is queued ahead of normal background work in the next-batch
    /// scheduler. No network operation occurs on the caller's thread. Local
    /// reads/hash verification are synchronous; do not call with large assets
    /// from a frame-critical thread. Never returns partial or unverified bytes.
    pub fn read_asset(&self, id: &str) -> Result<Option<Vec<u8>>, InstantError> {
        let (ready, missing) = self.catalog.read(id)?;
        if ready.is_some() {
            let mut s = self.shared.lock().unwrap();
            if s.progress.phase == Phase::Running && !s.stop {
                if let Some(p) = &mut s.prediction { p.observe(&self.catalog,id); }
            }
            return Ok(ready);
        }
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
        if let Some(p) = &mut s.prediction { p.observe(&self.catalog,id); }
        Ok(None)
    }

    /// Signals cancellation between source attempts/batches. Joining can wait
    /// for current bounded source operations; custom sources must honor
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
    use crate::delivery::ChunkSource;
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
    fn adaptive_controller_increases_and_decreases_with_bounds() {
        let mut a = Adaptive::new(4, Duration::from_millis(100));
        for _ in 0..8 { a.observe(Duration::from_millis(50), false); }
        assert_eq!(a.width, 4);
        a.observe(Duration::from_millis(101), false);
        assert_eq!(a.width, 2);
        a.observe(Duration::from_millis(1), true);
        assert_eq!(a.width, 1);
        a.observe(Duration::from_secs(1), false);
        assert_eq!(a.width, 1);
    }

    #[test]
    fn adaptive_mode_preserves_verified_delivery_and_validates_target() {
        let tmp = tempfile::tempdir().unwrap();
        let mut p = prepare(fixture(|_| {}), Cache::open(tmp.path()).unwrap(), u64::MAX, false).unwrap();
        assert!(p.enable_adaptive_bandwidth(Duration::ZERO).is_err());
        p.enable_adaptive_bandwidth(Duration::from_millis(100)).unwrap();
        let mut s = p.start().unwrap();
        assert_eq!(s.wait().phase, Phase::Complete);
        assert_eq!(s.adaptive_width(), Some(1));
        assert_eq!(s.read_asset("b").unwrap().unwrap(), b"bravoalpha");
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
    #[test]
    fn seeded_prediction_reorders_signed_chunks_and_reports_priority_bytes() {
        struct Logged { data:HashMap<String,Vec<u8>>, log:Arc<Mutex<Vec<String>>> }
        impl ChunkSource for Logged {
            fn fetch(&self,c:&Chunk)->Result<Vec<u8>,DeliveryError>{
                self.log.lock().unwrap().push(c.hash.clone());
                self.data.get(&c.hash).cloned().ok_or(DeliveryError::Response)
            }
        }
        let f=fixture(|_|{}); let tmp=tempfile::tempdir().unwrap();
        let log=Arc::new(Mutex::new(vec![]));
        let mut p=Prepared::prepare(&f.manifest,Cache::open(tmp.path()).unwrap(),
            vec![Box::new(Logged{data:f.data,log:log.clone()})],&f.index,u64::MAX).unwrap();
        p.enable_prediction(5).unwrap();
        p.seed_transition("boot","b").unwrap();
        p.observe_asset("boot").unwrap();
        let mut s=p.start().unwrap();
        assert_eq!(s.wait().phase,Phase::Complete);
        let deferred=&log.lock().unwrap()[2..];
        assert_eq!(deferred,[blake3::hash(b"bravo").to_hex().to_string(),blake3::hash(b"alpha").to_hex().to_string()]);
        assert_eq!(s.prediction_stats().unwrap().prioritized_bytes,5);
        assert_eq!(s.read_asset("b").unwrap().unwrap(),b"bravoalpha");
    }
    #[test]
    fn predictions_are_opt_in_and_unknown_ids_fail_closed() {
        let tmp=tempfile::tempdir().unwrap();
        let mut p=prepare(fixture(|_|{}),Cache::open(tmp.path()).unwrap(),u64::MAX,false).unwrap();
        assert!(p.seed_transition("boot","b").is_err());
        assert!(p.enable_prediction(0).is_err());
        assert!(p.enable_prediction(MAX_PREDICTION_BYTES+1).is_err());
        p.enable_prediction(4).unwrap();
        assert!(p.seed_transition("boot","../secret").is_err());
        p.seed_transition("boot","b").unwrap();
        p.observe_asset("boot").unwrap();
        let mut s=p.start().unwrap();
        assert_eq!(s.wait().phase,Phase::Complete);
        assert_eq!(s.prediction_stats().unwrap().prioritized_bytes,0);
        s.disable_prediction();
        assert!(s.prediction_stats().is_none());
    }
    #[test]
    fn demand_precedes_prediction_at_next_batch() {
        struct Logged { data:HashMap<String,Vec<u8>>, log:Arc<Mutex<Vec<String>>> }
        impl ChunkSource for Logged {
            fn fetch(&self,c:&Chunk)->Result<Vec<u8>,DeliveryError>{
                self.log.lock().unwrap().push(c.hash.clone());
                self.data.get(&c.hash).cloned().ok_or(DeliveryError::Response)
            }
        }
        let f=fixture(|_|{}); let tmp=tempfile::tempdir().unwrap();
        let log=Arc::new(Mutex::new(vec![]));
        let mut p=Prepared::prepare(&f.manifest,Cache::open(tmp.path()).unwrap(),
            vec![Box::new(Logged{data:f.data,log:log.clone()})],&f.index,u64::MAX).unwrap();
        p.enable_prediction(10).unwrap();
        p.seed_transition("boot","b").unwrap();
        p.observe_asset("boot").unwrap();
        let demand=blake3::hash(b"alpha").to_hex().to_string();
        let guess=blake3::hash(b"bravo").to_hex().to_string();
        let shared=Mutex::new(Shared {adaptive:None,prediction:p.prediction,progress:p.progress,pending:VecDeque::from([demand.clone()]),stop:false});
        // Both are available from the synthetic source. Concurrency is one.
        run_worker(&shared,&p.catalog.cache,p.remaining,&p.pool,p.budget).unwrap();
        // Only bravo can be prediction-selected: alpha was already demanded.
        assert_eq!(shared.lock().unwrap().prediction.as_ref().unwrap().stats().prioritized_bytes,5);
        assert!(p.catalog.cache.read(&chunk(b"alpha",false)).unwrap().is_some());
        assert!(p.catalog.cache.read(&chunk(b"bravo",false)).unwrap().is_some());
        assert_eq!(&log.lock().unwrap()[2..],&[demand,guess]);
    }

}
