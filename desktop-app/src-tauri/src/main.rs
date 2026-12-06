#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use fluxbyte::{Chunk, Manifest, VerifiedManifest, MAX_MANIFEST};
use fluxbyte::delivery::{Cache, ChunkSource, DeliveryError, HttpsSource, Selection};
use fluxbyte::bandwidth::PayloadRate;
use fluxbyte::parallel::{Source, SourcePool, DEFAULT_WORKERS};
use fluxbyte::policy::{Approval, LiveApproval};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, fs, io::Read, path::{Path,PathBuf},
    sync::{Arc,Mutex,atomic::{AtomicBool,Ordering}},time::{Duration,Instant}};
use tauri::{Manager, State};
mod queue;
mod catalog;
mod rate_settings;
use rate_settings::RateSettings;
type QueueState = Arc<Result<Mutex<queue::Store>, String>>;

type JobResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Clone, Serialize)]
struct Snapshot {
    phase: &'static str,
    queue_id: Option<u32>,
    mode: String,
    selection: String,
    verified_bytes: u64,
    total_bytes: u64,
    startup_bytes: u64,
    stored_bytes: u64,
    cache_hit_bytes: u64,
    verified_rate: u64,
    eta_seconds: Option<u64>,
    message: String,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self { phase:"idle",queue_id:None,mode:String::new(),selection:String::new(),verified_bytes:0,
            total_bytes:0,startup_bytes:0,stored_bytes:0,cache_hit_bytes:0,verified_rate:0,eta_seconds:None,
            message:"Choose the offline demo or a provisioned independent package.".into() }
    }
}

#[derive(Default)]
struct Shared {
    status: Mutex<Snapshot>,
    cancel: AtomicBool,
}
struct AppState {
    shared: Arc<Shared>,
    demo_cache: Arc<tempfile::TempDir>,
    // Captured once from the trusted launch environment, never from the WebView.
    profile: Option<PathBuf>,
    queue: QueueState,
    catalog: Option<catalog::Config>,
    rate: Mutex<Result<rate_settings::Store,String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    manifest: PathBuf,
    signature: String,
    publisher_key: String,
    package: String,
    minimum_version: u64,
    cache: PathBuf,
    max_missing_bytes: u64,
    origins: Vec<String>,
}

fn hex<const N:usize>(s:&str) -> Result<[u8;N],Box<dyn std::error::Error>> {
    if s.len()!=2*N || !s.is_ascii() { return Err("Invalid signature or publisher key".into()); }
    let mut out=[0;N];
    for (i,b) in out.iter_mut().enumerate() { *b=u8::from_str_radix(&s[2*i..2*i+2],16)?; }
    Ok(out)
}
fn read_limited(path:&Path,max:u64) -> Result<Vec<u8>,Box<dyn std::error::Error>> {
    if !path.is_absolute() || !fs::symlink_metadata(path)?.is_file() {
        return Err("Expected an absolute regular file".into());
    }
    let mut bytes=Vec::new();
    fs::File::open(path)?.take(max+1).read_to_end(&mut bytes)?;
    if bytes.len() as u64>max { return Err("Metadata file exceeds size limit".into()); }
    Ok(bytes)
}

struct Demo(HashMap<String,Vec<u8>>);
impl ChunkSource for Demo {
    fn fetch(&self,c:&Chunk)->Result<Vec<u8>,DeliveryError> {
        std::thread::sleep(Duration::from_millis(120));
        self.0.get(&c.hash).cloned().ok_or(DeliveryError::Response)
    }
}

fn demo_fixture()->Result<(VerifiedManifest,Vec<Source>),Box<dyn std::error::Error>> {
    let mut data=HashMap::new();
    let chunks=(0..16).map(|i| {
        let bytes=vec![i as u8;256*1024];
        let hash=blake3::hash(&bytes).to_hex().to_string();
        data.insert(hash.clone(),bytes);
        Chunk{hash,size:256*1024,startup:i<4}
    }).collect();
    let bytes=serde_json::to_vec(&Manifest{schema:1,package:"desktop-offline-demo".into(),version:1,chunks})?;
    // Public fixture key, restricted to generated offline data. Never used for external packages.
    let key=SigningKey::from_bytes(&[42;32]);
    let mut signed=b"fluxbyte-manifest-v1\0".to_vec();signed.extend_from_slice(&bytes);
    let manifest=VerifiedManifest::verify(&bytes,&key.sign(&signed),&key.verifying_key(),"desktop-offline-demo",1)?;
    Ok((manifest,vec![Box::new(Demo(data))]))
}

fn deliver(shared:&Shared,manifest:&VerifiedManifest,cache:&Cache,sources:Vec<Source>,selection:Selection,budget:u64,live:Option<&LiveApproval<'_>>,rate_kib:Option<u64>)->JobResult {
    {
        let mut s=shared.status.lock().map_err(|_| "State unavailable")?;
        s.total_bytes=match selection {Selection::Startup=>manifest.startup_bytes(),Selection::All=>manifest.total_bytes()};
        s.startup_bytes=manifest.startup_bytes();
        s.message="Verifying content in the Rust engine".into();
    }
    let mut pool=SourcePool::new(sources,DEFAULT_WORKERS)?;
    // External transfers adapt within the existing worker ceiling. The
    // offline demo keeps deterministic fixed scheduling.
    if live.is_some(){
        pool=pool.with_adaptive_window();
        if let Some(rate)=rate_kib{pool=pool.with_payload_rate(PayloadRate::new(rate)?);}
    }
    let started=Instant::now();
    let result=pool.deliver_observed(manifest,cache,selection,budget,&|| {
        shared.cancel.load(Ordering::Acquire) || live.is_some_and(|grant|grant.stopped())
    },|report| {
        if let Ok(mut s)=shared.status.lock() {
            s.verified_bytes=report.verified_bytes;
            s.stored_bytes=report.stored_bytes;
            s.cache_hit_bytes=report.cache_hit_bytes;
            let seconds=started.elapsed().as_secs_f64();
            s.verified_rate=if seconds>=0.5 {(report.stored_bytes as f64/seconds) as u64} else {0};
            s.eta_seconds=if s.verified_rate>0 && s.verified_bytes<s.total_bytes {
                Some((s.total_bytes-s.verified_bytes).div_ceil(s.verified_rate))
            } else {None};
        }
    });
    if let Some(grant)=live {grant.check_now()?;}
    result?;
    Ok(())
}

fn checked_profile(path:&Path,expected:Option<&str>)->Result<Vec<u8>,Box<dyn std::error::Error>> {
    let bytes=read_limited(path,64*1024)?;
    if expected.is_some_and(|digest| blake3::hash(&bytes).to_hex().as_str()!=digest) {
        return Err("Provisioned profile changed; remove and requeue after reviewing it".into());
    }
    Ok(bytes)
}
fn external(shared:&Shared,path:&Path,selection:Selection,expected:Option<&str>,catalog:&catalog::Config,rate_kib:Option<u64>)->JobResult {
    let profile_bytes=checked_profile(path,expected)?;
    let p:Profile=serde_json::from_slice(&profile_bytes)?;
    let bytes=read_limited(&p.manifest,MAX_MANIFEST as u64)?;
    let key=VerifyingKey::from_bytes(&hex::<32>(&p.publisher_key)?)?;
    let signature=Signature::from_bytes(&hex::<64>(&p.signature)?);
    catalog.check(&p.package,&profile_bytes,&key,&bytes)?;
    let manifest=VerifiedManifest::verify(&bytes,&signature,&key,&p.package,p.minimum_version)?;
    let approval=Approval::load()?;
    approval.authorize(&manifest,&bytes,&key,"fetch",&p.cache,p.max_missing_bytes)?;
    if p.origins.len()>16 { return Err("Too many origins".into()); }
    for origin in &p.origins { approval.origin(origin)?; }
    let sources=p.origins.iter().map(|s| HttpsSource::new(s).map(|source|Box::new(source) as Source))
        .collect::<Result<Vec<_>,_>>()?;
    let _lease=approval.cache_session(&p.cache,p.max_missing_bytes)?;
    let live=approval.live_guard(&manifest);
    let cache=Cache::open(&p.cache)?;
    deliver(shared,&manifest,&cache,sources,selection,p.max_missing_bytes,Some(&live),rate_kib)
}

#[tauri::command]
fn status(state:State<'_,AppState>)->Result<Snapshot,String> {
    state.shared.status.lock().map(|s|s.clone()).map_err(|_|"State unavailable".into())
}

#[tauri::command]
fn provisioned(state:State<'_,AppState>)->bool { state.profile.is_some() && state.catalog.is_some() }

#[tauri::command]
fn catalog_list(state:State<'_,AppState>)->Result<Vec<catalog::Entry>,String> {
    match &state.catalog {Some(c)=>c.entries(),None=>Ok(Vec::new())}
}

#[tauri::command]
fn rate_get(state:State<'_,AppState>)->Result<RateSettings,String>{
    let guard=state.rate.lock().map_err(|_|"Download settings unavailable".to_string())?;
    Ok(guard.as_ref().map_err(|e|e.clone())?.settings())
}
#[tauri::command]
fn rate_set(state:State<'_,AppState>,rate_kib:Option<u64>)->Result<RateSettings,String>{
    // Same lock ordering as start_transfer; capture one immutable rate per job.
    let status=state.shared.status.lock().map_err(|_|"State unavailable")?;
    if matches!(status.phase,"running"|"stopping"){return Err("Stop the active transfer before changing its rate".into());}
    let mut guard=state.rate.lock().map_err(|_|"Download settings unavailable")?;
    let settings=guard.as_mut().map_err(|e|e.clone())?;
    settings.select(rate_kib)
}

#[tauri::command]
fn cancel(state:State<'_,AppState>)->Result<(),String> {
    let mut s=state.shared.status.lock().map_err(|_|"State unavailable")?;
    if s.phase=="running" || s.phase=="stopping" {
        state.shared.cancel.store(true,Ordering::Release);
        s.phase="stopping";
        s.message="Stopping after in-flight verified work finishes".into();
    }
    Ok(())
}

fn queue_lock(state:&QueueState)->Result<std::sync::MutexGuard<'_,queue::Store>,String> {
    state.as_ref().as_ref().map_err(|e|e.clone())?.lock().map_err(|_|"Queue state unavailable".into())
}

#[tauri::command]
fn queue_list(state:State<'_,AppState>)->Result<Vec<queue::Entry>,String> {
    Ok(queue_lock(&state.queue)?.entries())
}
#[tauri::command]
fn queue_add(state:State<'_,AppState>,mode:String,selection:String)->Result<queue::Entry,String> {
    let digest=match mode.as_str() {
        "demo"=>None,
        "independent"=>{
            if state.catalog.is_none() {return Err("No signed catalog configured".into());}
            let path=state.profile.as_deref().ok_or("No trusted independent package provisioned")?;
            let bytes=checked_profile(path,None).map_err(|e|e.to_string())?;
            Some(blake3::hash(&bytes).to_hex().to_string())
        }
        _=>return Err("Unsupported content".into()),
    };
    queue_lock(&state.queue)?.add(mode,selection,digest)
}
#[tauri::command]
fn queue_remove(state:State<'_,AppState>,id:u32)->Result<(),String> {
    let status=state.shared.status.lock().map_err(|_|"State unavailable")?;
    if matches!(status.phase,"running"|"stopping") {return Err("Stop the active transfer before removing queue entries".into());}
    queue_lock(&state.queue)?.remove(id)
}
#[tauri::command]
fn queue_start(state:State<'_,AppState>,id:u32)->Result<(),String> {
    start_transfer(&state,String::new(),String::new(),Some(id))
}
#[tauri::command]
fn start(state:State<'_,AppState>,mode:String,selection:String)->Result<(),String> {
    start_transfer(&state,mode,selection,None)
}

fn start_transfer(state:&AppState,mut mode:String,mut selection:String,queue_id:Option<u32>)->Result<(),String> {
    let shared=Arc::clone(&state.shared);
    let mut status=shared.status.lock().map_err(|_|"State unavailable")?;
    if matches!(status.phase,"running"|"stopping") {return Err("A transfer is already running".into());}
    let digest=if let Some(id)=queue_id {
        let entry=queue_lock(&state.queue)?.get(id)?;
        mode=entry.mode;selection=entry.selection;
        entry.profile_digest
    } else {None};
    let selected=match selection.as_str() {
        "startup"=>Selection::Startup,"all"=>Selection::All,_=>return Err("Unknown selection".into())
    };
    if !matches!(mode.as_str(),"demo"|"independent") { return Err("Unsupported content".into()); }
    if mode=="independent" && (state.profile.is_none() || state.catalog.is_none()) { return Err("Trusted profile and signed catalog required".into()); }
    let rate_kib=if mode=="independent" {
        state.rate.lock().map_err(|_|"Download settings unavailable")?.as_ref().map_err(|e|e.clone())?.settings().effective_kib
    }else{None};
    let cache=Arc::clone(&state.demo_cache);
    let profile=state.profile.clone();
    let catalog=state.catalog.clone();
    let queue=Arc::clone(&state.queue);
    shared.cancel.store(false,Ordering::Release);
    *status=Snapshot{phase:"running",queue_id,mode:mode.clone(),selection,..Snapshot::default()};
    drop(status);
    let worker=Arc::clone(&shared);
    if std::thread::Builder::new().name("fluxbyte-desktop-delivery".into()).spawn(move|| {
        let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||->JobResult {
            if mode=="demo" {
                let (manifest,sources)=demo_fixture()?;
                deliver(&worker,&manifest,&Cache::open(cache.path())?,sources,selected,manifest.total_bytes(),None,None)
            } else {
                external(&worker,profile.as_deref().ok_or("No profile")?,selected,digest.as_deref(),catalog.as_ref().ok_or("No signed catalog")?,rate_kib)
            }
        }));
        if let Ok(mut s)=worker.status.lock() {
            s.verified_rate=0;s.eta_seconds=None;
            match result {
                Ok(Ok(()))=>{
                    s.phase="complete";s.message="Selected content verified".into();
                    if let Some(id)=queue_id {
                        if let Err(e)=queue_lock(&queue).and_then(|mut q|q.remove(id)) {
                            s.message=format!("Selected content verified; queue entry retained: {e}");
                        }
                    }
                }
                Ok(Err(e)) if e.downcast_ref::<DeliveryError>().is_some_and(|e|matches!(e,DeliveryError::Cancelled))=>{
                    s.phase="cancelled";s.message="Stopped. Verified chunks can be reused.".into();
                }
                Ok(Err(e))=>{s.phase="failed";s.message=e.to_string();}
                Err(_)=>{s.phase="failed";s.message="Transfer worker stopped unexpectedly".into();}
            }
        }
    }).is_err() {
        if let Ok(mut s)=shared.status.lock() {s.phase="failed";s.message="Cannot start transfer worker".into();}
        return Err("Cannot start transfer worker".into());
    }
    Ok(())
}

fn main() {
    let demo_cache=tempfile::tempdir().expect("Unable to create isolated demo cache");
    tauri::Builder::default().setup(move |app| {
        let queue=app.path().app_data_dir().map_err(|e|e.to_string())
            .and_then(|dir|queue::Store::open(&dir)).map(Mutex::new);
        let rate=app.path().app_data_dir().map_err(|e|e.to_string())
            .and_then(|dir|rate_settings::Store::open(&dir,std::env::var_os("FLUXBYTE_DOWNLOAD_RATE_KIB").as_deref()));
        app.manage(AppState{shared:Arc::new(Shared::default()),demo_cache:Arc::new(demo_cache),
            profile:std::env::var_os("FLUXBYTE_DESKTOP_PROFILE").map(PathBuf::from),
            queue:Arc::new(queue),catalog:catalog::Config::from_env(),
            rate:Mutex::new(rate)});
        Ok(())
    })
        .invoke_handler(tauri::generate_handler![status,provisioned,start,cancel,queue_list,queue_add,queue_remove,queue_start,catalog_list,rate_get,rate_set])
        .run(tauri::generate_context!()).expect("Unable to start FluxByte desktop");
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offline_demo_reports_real_verified_progress_and_reuses_cache() {
        let dir=tempfile::tempdir().unwrap();
        let cache=Cache::open(dir.path()).unwrap();
        let shared=Shared::default();
        let (m,s)=demo_fixture().unwrap();
        deliver(&shared,&m,&cache,s,Selection::Startup,m.total_bytes(),None,None).unwrap();
        let first=shared.status.lock().unwrap().clone();
        assert_eq!(first.verified_bytes,1024*1024);
        assert_eq!(first.stored_bytes,1024*1024);
        let (m,s)=demo_fixture().unwrap();
        deliver(&shared,&m,&cache,s,Selection::All,m.total_bytes(),None,None).unwrap();
        let final_state=shared.status.lock().unwrap().clone();
        assert_eq!(final_state.verified_bytes,4*1024*1024);
        assert_eq!(final_state.cache_hit_bytes,1024*1024);
        assert_eq!(final_state.stored_bytes,3*1024*1024);
    }
    #[test]
    fn queued_profile_digest_is_checked_against_exact_bytes() {
        let dir=tempfile::tempdir().unwrap();
        let path=dir.path().join("profile.json");
        fs::write(&path,b"original").unwrap();
        let digest=blake3::hash(b"original").to_hex().to_string();
        assert_eq!(checked_profile(&path,Some(&digest)).unwrap(),b"original");
        fs::write(&path,b"changed").unwrap();
        assert!(checked_profile(&path,Some(&digest)).is_err());
    }
    #[test]
    fn cancelled_delivery_never_fetches() {
        let dir=tempfile::tempdir().unwrap();
        let cache=Cache::open(dir.path()).unwrap();
        let shared=Shared::default();
        shared.cancel.store(true,Ordering::Release);
        let (m,s)=demo_fixture().unwrap();
        assert!(deliver(&shared,&m,&cache,s,Selection::All,m.total_bytes(),None,None).is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(),0);
    }
}
