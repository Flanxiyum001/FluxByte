//! Synthetic real TCP/TLS benchmark matrix. Never opens a public listener or
//! accesses a game, commercial service, user cache or production credential.
use ed25519_dalek::{Signer,SigningKey};
use fluxbyte::{Chunk,Manifest,VerifiedManifest};
use fluxbyte::bandwidth::PayloadRate;
use fluxbyte::delivery::{Cache,ChunkSource,DeliveryError,Selection};
use fluxbyte::parallel::{Source,SourcePool};
use fluxbyte::peer::{PeerServer,PeerSource,ShareToken};
use rustls::pki_types::PrivatePkcs8KeyDer;
use serde_json::{json,Value};
use std::{io,net::TcpListener,sync::{Arc,atomic::{AtomicBool,Ordering}},thread,time::{Duration,Instant}};

const CHUNKS:usize=16;
const CHUNK_BYTES:usize=256*1024;
const SOURCES:usize=3;

struct DelayedPeer {peer:PeerSource,delay:Duration}
impl ChunkSource for DelayedPeer{
    fn fetch(&self,c:&Chunk)->Result<Vec<u8>,DeliveryError>{
        thread::sleep(self.delay);
        self.peer.fetch(c)
    }
    fn fetch_paced(&self,c:&Chunk,rate:&PayloadRate,stop:&dyn Fn()->bool)->Result<Vec<u8>,DeliveryError>{
        thread::sleep(self.delay);
        self.peer.fetch_paced(c,rate,stop)
    }
}
struct StopOnDrop(Arc<AtomicBool>);
impl Drop for StopOnDrop{
    fn drop(&mut self){self.0.store(true,Ordering::Release);}
}

fn run(adaptive:bool,rate_kib:Option<u64>,latencies:[u64;SOURCES])->Result<Value,Box<dyn std::error::Error>>{
    let source_dir=tempfile::tempdir()?;
    let target_dir=tempfile::tempdir()?;
    let mut chunks=Vec::new();
    for i in 0..CHUNKS{
        let data=vec![i as u8;CHUNK_BYTES];
        let hash=blake3::hash(&data).to_hex().to_string();
        std::fs::write(source_dir.path().join(&hash),&data)?;
        chunks.push(Chunk{hash,size:CHUNK_BYTES as u32,startup:i<2});
    }
    let manifest_bytes=serde_json::to_vec(&Manifest{schema:1,package:"synthetic-matrix".into(),version:1,chunks})?;
    let key=SigningKey::from_bytes(&[42;32]); // public test fixture only
    let mut signed=b"fluxbyte-manifest-v1\0".to_vec();
    signed.extend_from_slice(&manifest_bytes);
    let manifest=VerifiedManifest::verify(&manifest_bytes,&key.sign(&signed),&key.verifying_key(),"synthetic-matrix",1)?;
    let mut sources:Vec<Source>=Vec::new();
    let mut servers=Vec::new();
    for latency in latencies{
        let cert=rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let root=cert.cert.der().clone();
        let private=PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into();
        let mut token=[0;32];
        getrandom::fill(&mut token).map_err(|_|io::Error::other("randomness unavailable"))?;
        let listener=TcpListener::bind("127.0.0.1:0")?;
        let peer=PeerSource::new(listener.local_addr()?,"localhost",root.clone(),ShareToken::new(token)?)?;
        let server=PeerServer::new(&manifest,Cache::open(source_dir.path())?,vec![root],private,ShareToken::new(token)?,manifest.total_bytes())?;
        sources.push(Box::new(DelayedPeer{peer,delay:Duration::from_millis(latency)}));
        servers.push((server,listener));
    }
    let cache=Cache::open(target_dir.path())?;
    let mut pool=SourcePool::new(sources,SOURCES)?;
    if adaptive{pool=pool.with_adaptive_window();}
    if let Some(rate)=rate_kib{pool=pool.with_payload_rate(PayloadRate::new(rate)?);}
    let stopped=Arc::new(AtomicBool::new(false));
    let result=thread::scope(|scope|->Result<(Value,u64),Box<dyn std::error::Error>>{
        let stop_guard=StopOnDrop(stopped.clone());
        let mut workers=Vec::new();
        for (mut server,listener) in servers{
            let stop=stopped.clone();
            workers.push(thread::Builder::new().name("benchmark-peer".into()).spawn_scoped(scope,move||{
                server.serve_observed(listener,128,&||stop.load(Ordering::Acquire))
            })?);
        }
        let started=Instant::now();
        let mut startup_ms=None;
        let report=pool.deliver_observed(&manifest,&cache,Selection::All,manifest.total_bytes(),&||false,|progress|{
            if startup_ms.is_none()&&progress.verified_bytes>=manifest.startup_bytes(){
                startup_ms=Some(started.elapsed().as_secs_f64()*1000.0);
            }
        });
        let complete_ms=started.elapsed().as_secs_f64()*1000.0;
        drop(stop_guard);
        for worker in workers{
            match worker.join().map_err(|_|io::Error::other("benchmark peer panicked"))?{
                Ok(())|Err(DeliveryError::Cancelled)=>{},
                Err(e)=>return Err(e.into()),
            }
        }
        let report=report?;
        assert_eq!(report.delivery.verified_bytes,manifest.total_bytes());
        assert_eq!(report.delivery.stored_bytes,manifest.total_bytes());
        assert_eq!(report.delivery.verified_chunks,CHUNKS);
        assert_eq!(report.source_bytes.iter().sum::<u64>(),manifest.total_bytes());
        let start_ms=startup_ms.ok_or_else(||io::Error::other("startup progress missing"))?;
        assert!(start_ms<=complete_ms);
        Ok((json!({"scenario":"synthetic loopback TLS","os":std::env::consts::OS,
            "arch":std::env::consts::ARCH,"adaptive":adaptive,"rate_kib_per_s":rate_kib,
            "source_delay_ms":latencies,"source_count":SOURCES,"worker_ceiling":SOURCES,
            "payload_bytes":manifest.total_bytes(),"startup_bytes":manifest.startup_bytes(),
            "startup_ms":start_ms,"complete_ms":complete_ms,
            "verified_mib_per_s":manifest.total_bytes() as f64/(1024.0*1024.0)/(complete_ms/1000.0).max(0.001),
            "source_verified_bytes":report.source_bytes}),report.delivery.stored_bytes))
    })?;
    let (mut output,stored)=result;
    let warm=Instant::now();
    let cached=SourcePool::new(vec![],1)?.deliver(&manifest,&cache,Selection::All,0)?;
    assert_eq!(cached.delivery.cache_hit_bytes,stored);
    assert_eq!(cached.delivery.stored_bytes,0);
    output["warm_verify_ms"]=json!(warm.elapsed().as_secs_f64()*1000.0);
    Ok(output)
}

fn main()->Result<(),Box<dyn std::error::Error>>{
    // Delays model per-request latency only, not real packet loss or RTT.
    let profile=[0,15,60];
    for (adaptive,rate) in [(false,None),(true,None),(true,Some(2048))]{
        println!("{}",run(adaptive,rate,profile)?);
    }
    Ok(())
}
