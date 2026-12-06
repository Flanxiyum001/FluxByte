//! Bounded parallel delivery across explicitly configured sources.
//! One in-flight request per source object; never trust data or endpoints
//! obtained from discovery. No new network protocol or credential exchange.
use crate::{verify_chunk, Chunk, VerifiedManifest};
use crate::delivery::{Cache, ChunkSource, DeliveryError, Report, Selection, MAX_SOURCES, ATTEMPTS_PER_SOURCE};
use std::sync::Mutex;
use crate::bandwidth::PayloadRate;
use std::thread;
use std::time::{Duration,Instant};

pub const MAX_WORKERS: usize = 8;
pub const DEFAULT_WORKERS: usize = 4;
pub type Source = Box<dyn ChunkSource + Send>;

pub struct SourcePool {
    sources: Vec<Mutex<Source>>,
    width: usize,
    adaptive: bool,
    rate:Option<PayloadRate>,
}

// Conservative application-layer concurrency control, not a wire-rate cap.
// Start at one request; probe up on two clean batches; halve on retries or
// a substantial drop in measured verified payload throughput. Cache hits
// never count as network observations.
struct AdaptiveWindow { limit:usize, current:usize, clean:u8, baseline:Option<f64> }
impl AdaptiveWindow {
    fn new(limit:usize)->Self{Self{limit,current:1,clean:0,baseline:None}}
    fn observe(&mut self,bytes:u64,elapsed:Duration,retries:bool){
        if bytes==0{return;}
        let rate=bytes as f64/elapsed.as_secs_f64().max(0.001);
        let slowdown=self.baseline.is_some_and(|base|rate<base*0.60);
        if retries || slowdown {
            self.current=(self.current/2).max(1);self.clean=0;self.baseline=Some(rate);
        }else{
            self.baseline=Some(self.baseline.map_or(rate,|base|base*0.75+rate*0.25));
            self.clean=self.clean.saturating_add(1);
            if self.clean>=2{self.current=(self.current+1).min(self.limit);self.clean=0;}
        }
    }
}

#[derive(Debug)]
pub struct ParallelReport {
    pub delivery: Report,
    /// Successfully stored bytes by configured source index. Does not count
    /// cache hits, rejected data, retransmissions or protocol overhead.
    pub source_bytes: Vec<u64>,
}

pub(crate) struct BatchOutcome {
    pub report: ParallelReport,
    pub error: Option<DeliveryError>,
    retries: bool,
}

impl ParallelReport {
    fn new(count: usize) -> Self {
        Self { delivery: Report::default(), source_bytes: vec![0; count] }
    }

    fn add(&mut self, other: Self) {
        self.delivery.verified_bytes += other.delivery.verified_bytes;
        self.delivery.cache_hit_bytes += other.delivery.cache_hit_bytes;
        self.delivery.stored_bytes += other.delivery.stored_bytes;
        self.delivery.verified_chunks += other.delivery.verified_chunks;
        for (a,b) in self.source_bytes.iter_mut().zip(other.source_bytes) { *a += b; }
    }
}

impl SourcePool {
    pub fn new(sources: Vec<Source>, workers: usize) -> Result<Self, DeliveryError> {
        if sources.len() > MAX_SOURCES { return Err(DeliveryError::SourceCount); }
        if !(1..=MAX_WORKERS).contains(&workers) { return Err(DeliveryError::WorkerCount); }
        let width = workers.min(sources.len()).max(1);
        Ok(Self { sources: sources.into_iter().map(Mutex::new).collect(), width,adaptive:false,rate:None })
    }

    pub fn width(&self) -> usize { self.width }
    /// Opt-in adaptation for deliver()/deliver_observed(), keeping the
    /// configured worker count as a hard ceiling. VFS batch sizing unchanged.
    pub fn with_adaptive_window(mut self)->Self{self.adaptive=true;self}
    pub fn with_payload_rate(mut self,rate:PayloadRate)->Self{self.rate=Some(rate);self}
    pub fn with_operator_payload_rate(mut self)->Result<Self,DeliveryError>{self.rate=PayloadRate::from_env()?;Ok(self)}

    /// Complete the startup group before scheduling any deferred chunk.
    /// A pool must be used by only one delivery/session at a time; each
    /// delivery must have exclusive write ownership of its private cache.
    pub fn deliver(&mut self, manifest: &VerifiedManifest, cache: &Cache, selection: Selection,
        max_missing_bytes: u64) -> Result<ParallelReport, DeliveryError>
    {
        self.deliver_observed(manifest, cache, selection, max_missing_bytes, &|| false, |_| {})
    }

    /// Same verification and budget as deliver, with cooperative cancellation
    /// and cumulative verified-byte reporting at completed batch boundaries.
    pub fn deliver_observed(&mut self, manifest: &VerifiedManifest, cache: &Cache, selection: Selection,
        max_missing_bytes: u64, stop: &(dyn Fn() -> bool + Sync),
        mut progress: impl FnMut(&Report)) -> Result<ParallelReport, DeliveryError>
    {
        if stop() { return Err(DeliveryError::Cancelled); }
        if selection == Selection::Startup && manifest.startup_bytes() == 0 {
            return Err(DeliveryError::EmptyStartup);
        }
        let plan = manifest.plan();
        let mut report = ParallelReport::new(self.sources.len());
        let mut offset = 0usize;
        let mut window=AdaptiveWindow::new(self.width);
        for startup in [true, false] {
            if !startup && selection == Selection::Startup { break; }
            let group: Vec<_> = plan.iter().filter(|c| c.startup == startup).map(|c| (**c).clone()).collect();
            let mut pos=0;
            while pos<group.len(){
                if stop() { return Err(DeliveryError::Cancelled); }
                let width=if self.adaptive{window.current}else{self.width};
                let end=(pos+width).min(group.len());let batch=&group[pos..end];
                let started=Instant::now();
                let outcome = self.batch(cache, batch, max_missing_bytes.saturating_sub(report.delivery.stored_bytes), offset, stop);
                if self.adaptive && outcome.error.is_none(){window.observe(outcome.report.delivery.stored_bytes,started.elapsed(),outcome.retries);}
                pos=end;
                offset = offset.wrapping_add(batch.len());
                report.add(outcome.report);
                progress(&report.delivery);
                if let Some(error) = outcome.error { return Err(error); }
                if stop() { return Err(DeliveryError::Cancelled); }
            }
        }
        Ok(report)
    }

    fn fetch(&self, cache: &Cache, chunk: &Chunk, primary: usize,
        stop: &(dyn Fn() -> bool + Sync)) -> Result<Option<(usize,bool)>, DeliveryError>
    {
        let count = self.sources.len();
        for step in 0..count {
            if stop() { return Ok(None); }
            let index = (primary % count + step) % count;
            // Only one source mutex is ever held. Distinct workers can fetch
            // simultaneously; fallbacks serialize on an already busy source.
            let source = self.sources[index].lock().map_err(|_| DeliveryError::WorkerFailed)?;
            for attempt in 0..ATTEMPTS_PER_SOURCE {
                if stop() { return Ok(None); }
                let fetched=match self.rate.as_ref(){Some(rate)=>source.fetch_paced(chunk,rate,stop),None=>source.fetch(chunk)};
                if matches!(&fetched,Err(DeliveryError::RateUnsupported)){return Err(DeliveryError::RateUnsupported);}
                if let Ok(data) = fetched {
                    if verify_chunk(chunk, &data).is_ok() {
                        drop(source);
                        // Finish a verified in-flight write even after cancel.
                        cache.store(chunk, &data)?;
                        return Ok(Some((index,step>0 || attempt>0)));
                    }
                }
            }
        }
        if stop() { Ok(None) } else { Err(DeliveryError::Unavailable(chunk.hash.clone())) }
    }

    /// The caller owns the queue and passes unique, signed chunk descriptors
    /// in priority order, at most width() at a time. Pre-reserve every missing
    /// payload before spawning workers. Never start an over-budget transfer.
    pub(crate) fn batch(&self, cache: &Cache, chunks: &[Chunk], budget: u64,
        offset: usize, stop: &(dyn Fn() -> bool + Sync)) -> BatchOutcome
    {
        let mut report = ParallelReport::new(self.sources.len());
        let mut error = None;
        let mut reserved = 0u64;
        let mut retries=false;
        let mut jobs = Vec::new();
        if chunks.len() > self.width {
            return BatchOutcome { report, error: Some(DeliveryError::WorkerCount),retries };
        }
        for chunk in chunks {
            if stop() { break; }
            let size = u64::from(chunk.size);
            match cache.read(chunk) {
                Ok(Some(_)) => {
                    report.delivery.cache_hit_bytes += size;
                    report.delivery.verified_bytes += size;
                    report.delivery.verified_chunks += 1;
                }
                Ok(None) => {
                    if size > budget.saturating_sub(reserved) {
                        error = Some(DeliveryError::Budget);
                        break;
                    }
                    reserved += size;
                    jobs.push(chunk);
                }
                Err(e) => { error = Some(e); break; }
            }
        }
        thread::scope(|scope| {
            let mut handles = Vec::with_capacity(jobs.len());
            for (i, chunk) in jobs.into_iter().enumerate() {
                let primary = offset.wrapping_add(i);
                match thread::Builder::new().name("fluxbyte-transfer".into()).spawn_scoped(scope, move || {
                    self.fetch(cache, chunk, primary, stop)
                }) {
                    Ok(handle) => handles.push((chunk, handle)),
                    Err(e) => {
                        if error.is_none() { error = Some(e.into()); }
                        break;
                    }
                }
            }
            for (chunk, handle) in handles {
                match handle.join() {
                    Ok(Ok(Some((source,retried)))) => {
                        retries|=retried;
                        let size = u64::from(chunk.size);
                        report.delivery.stored_bytes += size;
                        report.delivery.verified_bytes += size;
                        report.delivery.verified_chunks += 1;
                        report.source_bytes[source] += size;
                    }
                    Ok(Ok(None)) => {}
                    Ok(Err(e)) => { if error.is_none() { error = Some(e); } }
                    Err(_) => { if error.is_none() { error = Some(DeliveryError::WorkerFailed); } }
                }
            }
        });
        BatchOutcome { report, error,retries }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Manifest;
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::HashMap;
    use std::sync::{Arc, mpsc, atomic::{AtomicBool, Ordering}};
    use std::time::Duration;

    fn fixture() -> (VerifiedManifest, HashMap<String, Vec<u8>>) {
        let mut data = HashMap::new();
        let chunks = [("late", false), ("boot", true), ("menu", true), ("next", false)]
            .into_iter().map(|(value, startup)| {
                let bytes = value.as_bytes().to_vec();
                let hash = blake3::hash(&bytes).to_hex().to_string();
                data.insert(hash.clone(), bytes);
                Chunk { hash, size: 4, startup }
            }).collect();
        let manifest = Manifest { schema: 1, package: "parallel-fixture".into(), version: 1, chunks };
        let key = SigningKey::from_bytes(&[42;32]); // test only
        let bytes = serde_json::to_vec(&manifest).unwrap();
        let mut msg = b"fluxbyte-manifest-v1\0".to_vec(); msg.extend_from_slice(&bytes);
        (VerifiedManifest::verify(&bytes, &key.sign(&msg), &key.verifying_key(), "parallel-fixture", 1).unwrap(), data)
    }

    struct Mock { data: HashMap<String, Vec<u8>>, corrupt: bool, log: Arc<Mutex<Vec<(usize,bool)>>>, id: usize }
    impl ChunkSource for Mock {
        fn fetch(&self, c: &Chunk) -> Result<Vec<u8>, DeliveryError> {
            self.log.lock().unwrap().push((self.id,c.startup));
            if self.corrupt { return Ok(vec![0; c.size as usize]); }
            self.data.get(&c.hash).cloned().ok_or(DeliveryError::Response)
        }
    }
    fn mock(data: &HashMap<String,Vec<u8>>, log: &Arc<Mutex<Vec<(usize,bool)>>>, id: usize, corrupt: bool) -> Source {
        Box::new(Mock { data: data.clone(), log: log.clone(), id, corrupt })
    }

    #[test]
    fn unsupported_paced_source_never_runs_unlimited_and_cache_hits_need_no_pacing(){
        let (m,data)=fixture();let tmp=tempfile::tempdir().unwrap();
        let cache=Cache::open(tmp.path()).unwrap();
        let log=Arc::new(Mutex::new(Vec::new()));
        let mut pool=SourcePool::new(vec![mock(&data,&log,0,false)],1).unwrap().with_payload_rate(PayloadRate::new(256).unwrap());
        assert!(matches!(pool.deliver(&m,&cache,Selection::All,m.total_bytes()),Err(DeliveryError::RateUnsupported)));
        assert!(log.lock().unwrap().is_empty());
        for c in m.plan(){cache.store(c,data.get(&c.hash).unwrap()).unwrap();}
        let report=pool.deliver(&m,&cache,Selection::All,0).unwrap();
        assert_eq!(report.delivery.cache_hit_bytes,m.total_bytes());
        assert_eq!(report.delivery.stored_bytes,0);
    }
    #[test]
    fn adaptive_window_is_bounded_and_reacts_to_pressure(){
        let mut w=AdaptiveWindow::new(4);
        let fast=Duration::from_millis(100);
        assert_eq!(w.current,1);
        for _ in 0..10{w.observe(1000,fast,false);}
        assert_eq!(w.current,4);
        w.observe(1000,fast,true);assert_eq!(w.current,2);
        w.observe(1000,Duration::from_secs(2),false);assert_eq!(w.current,1);
        for _ in 0..20{w.observe(0,fast,false);}
        assert_eq!(w.current,1);
    }
    #[test]
    fn adaptive_delivery_preserves_priority_and_verification(){
        let (m,data)=fixture();let tmp=tempfile::tempdir().unwrap();
        let log=Arc::new(Mutex::new(Vec::new()));
        let mut pool=SourcePool::new(vec![mock(&data,&log,0,false),mock(&data,&log,1,false)],2).unwrap().with_adaptive_window();
        let report=pool.deliver(&m,&Cache::open(tmp.path()).unwrap(),Selection::All,m.total_bytes()).unwrap();
        assert_eq!(report.delivery.verified_chunks,4);
        assert_eq!(report.delivery.verified_bytes,m.total_bytes());
        let entries=log.lock().unwrap();
        assert!(entries[..2].iter().all(|(_,startup)|*startup));
        assert!(entries[2..].iter().all(|(_,startup)|!*startup));
    }
    #[test]
    fn two_sources_are_in_flight_at_once() {
        struct Gate { data: HashMap<String,Vec<u8>>, entered: mpsc::Sender<usize>, release: mpsc::Receiver<()>, id: usize }
        impl ChunkSource for Gate {
            fn fetch(&self, c: &Chunk) -> Result<Vec<u8>, DeliveryError> {
                self.entered.send(self.id).map_err(|_| DeliveryError::Response)?;
                self.release.recv_timeout(Duration::from_secs(5)).map_err(|_| DeliveryError::Response)?;
                self.data.get(&c.hash).cloned().ok_or(DeliveryError::Response)
            }
        }
        let (m,data) = fixture();
        let tmp = tempfile::tempdir().unwrap();
        let cache = Cache::open(tmp.path()).unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (a_tx,a_rx) = mpsc::channel();
        let (b_tx,b_rx) = mpsc::channel();
        let mut pool = SourcePool::new(vec![
            Box::new(Gate { data: data.clone(), entered: entered_tx.clone(), release: a_rx, id: 0 }),
            Box::new(Gate { data, entered: entered_tx, release: b_rx, id: 1 }),
        ], 2).unwrap();
        let worker = thread::spawn(move || pool.deliver(&m,&cache,Selection::Startup,8));
        let a = entered_rx.recv_timeout(Duration::from_secs(3));
        let b = entered_rx.recv_timeout(Duration::from_secs(3));
        let _ = a_tx.send(()); let _ = b_tx.send(());
        let result = worker.join().unwrap().unwrap();
        assert_ne!(a.unwrap(),b.unwrap());
        assert_eq!(result.source_bytes,vec![4,4]);
        assert_eq!(result.delivery.stored_bytes,8);
    }

    #[test]
    fn strict_startup_barrier_and_no_duplicate_downloads() {
        let (m,data) = fixture();
        let tmp = tempfile::tempdir().unwrap();
        let cache = Cache::open(tmp.path()).unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut pool = SourcePool::new(vec![mock(&data,&log,0,false),mock(&data,&log,1,false)],2).unwrap();
        let result = pool.deliver(&m,&cache,Selection::All,16).unwrap();
        assert_eq!(result.delivery.verified_chunks,4);
        assert_eq!(result.source_bytes,vec![8,8]);
        let entries = log.lock().unwrap();
        assert_eq!(entries.len(),4);
        assert!(entries[..2].iter().all(|e| e.1));
        assert!(entries[2..].iter().all(|e| !e.1));
        drop(entries);
        let mut offline = SourcePool::new(vec![],4).unwrap();
        let reused = offline.deliver(&m,&cache,Selection::All,0).unwrap();
        assert_eq!(reused.delivery.cache_hit_bytes,16);
        assert_eq!(reused.delivery.stored_bytes,0);
    }

    #[test]
    fn corrupt_source_falls_back_and_is_not_credited() {
        let (m,data) = fixture();
        let tmp = tempfile::tempdir().unwrap();
        let cache = Cache::open(tmp.path()).unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut pool = SourcePool::new(vec![mock(&data,&log,0,true),mock(&data,&log,1,false)],2).unwrap();
        let result = pool.deliver(&m,&cache,Selection::Startup,8).unwrap();
        assert_eq!(result.source_bytes,vec![0,8]);
        assert_eq!(log.lock().unwrap().iter().filter(|e| e.0==0).count(),2);
    }

    #[test]
    fn budget_reserved_before_workers_and_resume_is_exact() {
        let (m,data) = fixture();
        let tmp = tempfile::tempdir().unwrap();
        let cache = Cache::open(tmp.path()).unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut pool = SourcePool::new(vec![mock(&data,&log,0,false),mock(&data,&log,1,false)],2).unwrap();
        assert!(matches!(pool.deliver(&m,&cache,Selection::All,7),Err(DeliveryError::Budget)));
        assert_eq!(log.lock().unwrap().len(),1);
        let result = pool.deliver(&m,&cache,Selection::All,12).unwrap();
        assert_eq!(result.delivery.cache_hit_bytes,4);
        assert_eq!(result.delivery.stored_bytes,12);
    }

    #[test]
    fn cancellation_before_batch_prevents_source_requests() {
        let (m,data) = fixture();
        let tmp = tempfile::tempdir().unwrap();
        let cache = Cache::open(tmp.path()).unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let pool = SourcePool::new(vec![mock(&data,&log,0,false),mock(&data,&log,1,false)],2).unwrap();
        let chunks: Vec<_> = m.plan().into_iter().take(2).cloned().collect();
        let cancelled = AtomicBool::new(true);
        let outcome = pool.batch(&cache,&chunks,8,0,&|| cancelled.load(Ordering::Acquire));
        assert!(outcome.error.is_none());
        assert_eq!(outcome.report.delivery.stored_bytes,0);
        assert!(log.lock().unwrap().is_empty());
    }

    #[test]
    fn worker_and_source_limits_are_enforced() {
        assert!(SourcePool::new(vec![],0).is_err());
        assert!(SourcePool::new(vec![],MAX_WORKERS+1).is_err());
        let (_,data) = fixture();
        let log = Arc::new(Mutex::new(Vec::new()));
        let sources = (0..=MAX_SOURCES).map(|i| mock(&data,&log,i,false)).collect();
        assert!(SourcePool::new(sources,4).is_err());
        let sources = (0..MAX_SOURCES).map(|i| mock(&data,&log,i,false)).collect();
        assert_eq!(SourcePool::new(sources,MAX_WORKERS).unwrap().width(),MAX_WORKERS);
        assert_eq!(SourcePool::new(vec![],4).unwrap().width(),1);
    }

    #[test]
    fn all_sources_corrupt_never_publish_data() {
        let (m,data) = fixture();
        let tmp = tempfile::tempdir().unwrap();
        let cache = Cache::open(tmp.path()).unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut pool = SourcePool::new(vec![mock(&data,&log,0,true),mock(&data,&log,1,true)],2).unwrap();
        assert!(pool.deliver(&m,&cache,Selection::Startup,8).is_err());
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(),0);
        assert_eq!(log.lock().unwrap().len(),8);
    }
}
