#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use fluxbyte::{Chunk, Manifest, VerifiedManifest, MAX_MANIFEST};
use fluxbyte::delivery::{Cache, ChunkSource, DeliveryError, HttpsSource, Selection};
use fluxbyte::parallel::{Source, SourcePool, DEFAULT_WORKERS};
use fluxbyte::policy::{Approval, LiveApproval};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, fs, io::Read, path::{Path,PathBuf},
    sync::{Arc,Mutex,atomic::{AtomicBool,Ordering}},time::{Duration,Instant}};
use tauri::State;

type JobResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Clone, Serialize)]
struct Snapshot {
    phase: &'static str,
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
        Self { phase:"idle",mode:String::new(),selection:String::new(),verified_bytes:0,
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

fn deliver(shared:&Shared,manifest:&VerifiedManifest,cache:&Cache,sources:Vec<Source>,selection:Selection,budget:u64,live:Option<&LiveApproval<'_>>)->JobResult {
    {
        let mut s=shared.status.lock().map_err(|_| "State unavailable")?;
        s.total_bytes=match selection {Selection::Startup=>manifest.startup_bytes(),Selection::All=>manifest.total_bytes()};
        s.startup_bytes=manifest.startup_bytes();
        s.message="Verifying content in the Rust engine".into();
    }
    let mut pool=SourcePool::new(sources,DEFAULT_WORKERS)?;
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

fn external(shared:&Shared,path:&Path,selection:Selection)->JobResult {
    let p:Profile=serde_json::from_slice(&read_limited(path,64*1024)?)?;
    let bytes=read_limited(&p.manifest,MAX_MANIFEST as u64)?;
    let key=VerifyingKey::from_bytes(&hex::<32>(&p.publisher_key)?)?;
    let signature=Signature::from_bytes(&hex::<64>(&p.signature)?);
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
    deliver(shared,&manifest,&cache,sources,selection,p.max_missing_bytes,Some(&live))
}

#[tauri::command]
fn status(state:State<'_,AppState>)->Result<Snapshot,String> {
    state.shared.status.lock().map(|s|s.clone()).map_err(|_|"State unavailable".into())
}

#[tauri::command]
fn provisioned(state:State<'_,AppState>)->bool { state.profile.is_some() }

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

#[tauri::command]
fn start(state:State<'_,AppState>,mode:String,selection:String)->Result<(),String> {
    let selected=match selection.as_str() {
        "startup"=>Selection::Startup,"all"=>Selection::All,_=>return Err("Unknown selection".into())
    };
    if !matches!(mode.as_str(),"demo"|"independent") { return Err("Unsupported content".into()); }
    if mode=="independent" && state.profile.is_none() { return Err("No trusted independent package provisioned".into()); }
    let shared=Arc::clone(&state.shared);
    let cache=Arc::clone(&state.demo_cache);
    let profile=state.profile.clone();
    {
        let mut s=shared.status.lock().map_err(|_|"State unavailable")?;
        if matches!(s.phase,"running"|"stopping") { return Err("A transfer is already running".into()); }
        shared.cancel.store(false,Ordering::Release);
        *s=Snapshot{phase:"running",mode:mode.clone(),selection,..Snapshot::default()};
    }
    let worker=Arc::clone(&shared);
    if std::thread::Builder::new().name("fluxbyte-desktop-delivery".into()).spawn(move|| {
        let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||->JobResult {
            if mode=="demo" {
                let (manifest,sources)=demo_fixture()?;
                deliver(&worker,&manifest,&Cache::open(cache.path())?,sources,selected,manifest.total_bytes(),None)
            } else {
                external(&worker,profile.as_deref().ok_or("No profile")?,selected)
            }
        }));
        if let Ok(mut s)=worker.status.lock() {
            s.verified_rate=0;s.eta_seconds=None;
            match result {
                Ok(Ok(()))=>{s.phase="complete";s.message="Selected content verified".into();}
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
    let state=AppState{shared:Arc::new(Shared::default()),demo_cache:Arc::new(demo_cache),
        profile:std::env::var_os("FLUXBYTE_DESKTOP_PROFILE").map(PathBuf::from)};
    tauri::Builder::default().manage(state)
        .invoke_handler(tauri::generate_handler![status,provisioned,start,cancel])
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
        deliver(&shared,&m,&cache,s,Selection::Startup,m.total_bytes(),None).unwrap();
        let first=shared.status.lock().unwrap().clone();
        assert_eq!(first.verified_bytes,1024*1024);
        assert_eq!(first.stored_bytes,1024*1024);
        let (m,s)=demo_fixture().unwrap();
        deliver(&shared,&m,&cache,s,Selection::All,m.total_bytes(),None).unwrap();
        let final_state=shared.status.lock().unwrap().clone();
        assert_eq!(final_state.verified_bytes,4*1024*1024);
        assert_eq!(final_state.cache_hit_bytes,1024*1024);
        assert_eq!(final_state.stored_bytes,3*1024*1024);
    }
    #[test]
    fn cancelled_delivery_never_fetches() {
        let dir=tempfile::tempdir().unwrap();
        let cache=Cache::open(dir.path()).unwrap();
        let shared=Shared::default();
        shared.cancel.store(true,Ordering::Release);
        let (m,s)=demo_fixture().unwrap();
        assert!(deliver(&shared,&m,&cache,s,Selection::All,m.total_bytes(),None).is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(),0);
    }
}
