//! Multi-peer delivery from one authenticated directory snapshot.
//! No discovery entry can create authorization or increase aggregate quotas.
use super::{directory,registry,Approval,PolicyError,SessionCheck,DiscoveredPeer};
use crate::{Chunk,VerifiedManifest,bandwidth::PayloadRate,delivery::{Cache,ChunkSource,DeliveryError,Selection},
    parallel::{Source,SourcePool,ParallelReport,MAX_WORKERS},peer::{PeerSource,ShareToken}};
use ed25519_dalek::VerifyingKey;
use serde::Deserialize;
use std::{collections::BTreeSet,fs,io::Cursor,path::{Path,PathBuf},sync::{Arc,Mutex}};
use rustls::pki_types::CertificateDer;
use zeroize::Zeroizing;

const MAX_PEERS:usize=8;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryGroupConfig{
    pub peers:Vec<DirectoryPeerConfig>,
    pub workers:usize,
    pub adaptive:bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryPeerConfig{
    pub approval:PathBuf,
    pub server_name:String,
    pub trust_pem:PathBuf,
    pub token_file:PathBuf,
}
impl DirectoryGroupConfig{
    pub fn load(path:&Path)->Result<Self,PolicyError>{
        let config:Self=serde_json::from_slice(&registry::read(path,64*1024)?).map_err(|_|PolicyError::Denied)?;
        config.validate()?;Ok(config)
    }
    fn validate(&self)->Result<(),PolicyError>{
        if !(2..=MAX_PEERS).contains(&self.peers.len())||!(1..=MAX_WORKERS).contains(&self.workers)
            ||self.peers.iter().any(|p|p.server_name.is_empty()||p.server_name.len()>253){
            return Err(PolicyError::Denied);
        }
        Ok(())
    }
}
struct Candidate{
    approval:Approval,
    root:CertificateDer<'static>,
    token:Zeroizing<[u8;32]>,
    name:String,
}
impl Candidate{
    fn load(spec:DirectoryPeerConfig)->Result<Self,PolicyError>{
        let approval=Approval::load_path(&spec.approval)?;
        #[cfg(unix)]{
            use std::os::unix::fs::PermissionsExt;
            if fs::metadata(&spec.token_file)?.permissions().mode()&0o077!=0{return Err(PolicyError::Denied);}
        }
        let bytes=Zeroizing::new(registry::read(&spec.token_file,32)?);
        let mut token=Zeroizing::new([0u8;32]);
        if bytes.len()!=32{return Err(PolicyError::Denied);}
        token.copy_from_slice(&bytes);
        let mut roots=rustls_pemfile::certs(&mut Cursor::new(registry::read(&spec.trust_pem,64*1024)?))
            .collect::<Result<Vec<_>,_>>()?;
        if roots.len()!=1{return Err(PolicyError::Denied);}
        Ok(Self{approval,root:roots.remove(0),token,name:spec.server_name})
    }
}
fn same_scope(candidates:&[Candidate])->Result<(),PolicyError>{
    if !(2..=MAX_PEERS).contains(&candidates.len()){return Err(PolicyError::Denied);}
    let first=&candidates[0].approval;
    let recipient=first.direct_wan.as_ref().ok_or(PolicyError::Denied)?.recipient;
    let mut grants=BTreeSet::new();let mut endpoints=BTreeSet::new();
    let mut tokens=BTreeSet::new();
    for c in candidates{
        let a=&c.approval;let g=a.direct_wan.as_ref().ok_or(PolicyError::Denied)?;
        if a.package!=first.package||a.manifest_blake3!=first.manifest_blake3||g.recipient!=recipient
            ||!grants.insert(&a.approval_digest)||!endpoints.insert(g.server)||!tokens.insert(&g.token_blake3){
            return Err(PolicyError::Denied);
        }
        a.direct_wan_pairing(g.server,None,c.root.as_ref(),&c.token,false)?;
    }
    Ok(())
}
struct GroupGate{
    // Serializes registry reads across worker threads so the private registry
    // ledger never contends with another grant within this same transfer.
    checks:Mutex<Vec<SessionCheck>>,
    peers:Vec<Arc<DiscoveredPeer>>,
}
impl GroupGate{
    fn stopped(&self)->bool{
        if self.peers.iter().any(|p|p.stopped()){return true;}
        let Ok(checks)=self.checks.lock()else{return true;};
        checks.iter().any(|g|g.stopped())||self.peers.iter().any(|p|p.stopped())
    }
    fn finish(&self)->Result<(),PolicyError>{
        let checks=self.checks.lock().map_err(|_|PolicyError::Registry)?;
        for check in checks.iter(){check.check_now()?;}
        if self.peers.iter().any(|p|p.stopped()){return Err(PolicyError::Registry);}
        Ok(())
    }
}
struct GroupSource{peer:PeerSource,gate:Arc<GroupGate>}
impl ChunkSource for GroupSource{
    fn fetch(&self,c:&Chunk)->Result<Vec<u8>,DeliveryError>{
        self.peer.fetch_inner(c,None,&||self.gate.stopped())
    }
    fn fetch_paced(&self,c:&Chunk,rate:&PayloadRate,stop:&dyn Fn()->bool)->Result<Vec<u8>,DeliveryError>{
        self.peer.fetch_inner(c,Some(rate),&||stop()||self.gate.stopped())
    }
}
/// All selected approvals must authorize the whole aggregate missing-byte
/// allowance and the same cache. One lease, one source pool, one shared
/// payload limiter. Any selected grant denial stops the entire session.
#[allow(clippy::too_many_arguments)]
pub fn deliver_directory_group(config:DirectoryGroupConfig,manifest:&VerifiedManifest,bytes:&[u8],
    publisher:&VerifyingKey,cache_path:&Path,budget:u64,selection:Selection)
    ->Result<ParallelReport,Box<dyn std::error::Error>>{
    config.validate()?;
    let workers=config.workers;let adaptive=config.adaptive;
    let candidates=config.peers.into_iter().map(Candidate::load).collect::<Result<Vec<_>,_>>()?;
    same_scope(&candidates)?;
    for c in &candidates{
        c.approval.authorize(manifest,bytes,publisher,"peer-fetch",cache_path,budget)?;
    }
    let lease=candidates[0].approval.cache_session(cache_path,budget)?;
    // Apply the most restrictive cache quota, not the sum of individual grants.
    for c in &candidates{
        lease.check_quota(cache_path,budget,c.approval.max_cache_bytes)?;
    }
    let (directory,observed)=directory::load_directory(&candidates[0].approval)?;
    let mut peers=Vec::with_capacity(candidates.len());
    let mut checks=Vec::with_capacity(candidates.len());
    for c in &candidates{
        let permit=directory::select(&directory,&c.approval,c.root.as_ref(),&c.token)?;
        c.approval.authorize(manifest,bytes,publisher,"peer-fetch",cache_path,budget)?;
        peers.push(Arc::new(directory::discovered(permit,&directory,observed)?));
        checks.push(c.approval.live_guard(manifest).into_owned());
    }
    let gate=Arc::new(GroupGate{checks:Mutex::new(checks),peers});
    let mut sources:Vec<Source>=Vec::new();
    for (c,found) in candidates.into_iter().zip(gate.peers.iter()){
        let peer=PeerSource::new_discovered(found.clone(),&c.name,c.root,ShareToken::new(*c.token)?)?;
        sources.push(Box::new(GroupSource{peer,gate:gate.clone()}));
    }
    let cache=Cache::open(cache_path)?;
    let mut pool=SourcePool::new(sources,workers)?.with_operator_payload_rate()?;
    if adaptive{pool=pool.with_adaptive_window();}
    let result=pool.deliver_observed(manifest,&cache,selection,budget,&||gate.stopped(),|_|{});
    gate.finish()?;
    let report=result?;
    drop(lease);
    Ok(report)
}

#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::json;
    fn candidate(server:&str,recipient:&str,grant:&str,token_byte:u8)->Candidate{
        let cert=rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let root=cert.cert.der().clone();
        let token=Zeroizing::new([token_byte;32]);
        let mut approval:Approval=serde_json::from_value(json!({
            "schema":1,"distribution":"independent","package":"indie","manifest_blake3":"a".repeat(64),
            "publisher_key_blake3":"e".repeat(64),"expires_unix":500,"operation":"peer-fetch","max_bytes":4096,
            "max_cache_bytes":8192,"cache_dir":"unused","origins":[],"peer_endpoints":[server,recipient],
            "redistribution_authorized":true,"direct_wan":{"server":server,"recipient":recipient,
                "server_cert_blake3":blake3::hash(root.as_ref()).to_hex().to_string(),
                "token_blake3":blake3::hash(token.as_ref()).to_hex().to_string()},"index_hash":null,"mount_target":null
        })).unwrap();
        approval.approval_digest=grant.repeat(64);
        Candidate{approval,root,token,name:"localhost".into()}
    }
    #[test]
    fn distinct_approved_pairings_share_only_one_recipient_scope(){
        let a=candidate("45.33.32.1:7443","46.33.32.1","b",7);
        let b=candidate("45.33.32.2:7443","46.33.32.1","c",8);
        assert!(same_scope(&[a,b]).is_ok());
        let a=candidate("45.33.32.1:7443","46.33.32.1","b",7);
        let b=candidate("45.33.32.2:7443","46.33.32.2","c",8);
        assert!(same_scope(&[a,b]).is_err());
        let a=candidate("45.33.32.1:7443","46.33.32.1","b",7);
        let b=candidate("45.33.32.2:7443","46.33.32.1","c",7);
        assert!(same_scope(&[a,b]).is_err());
        let a=candidate("45.33.32.1:7443","46.33.32.1","b",7);
        let b=candidate("45.33.32.1:7443","46.33.32.1","c",8);
        assert!(same_scope(&[a,b]).is_err());
    }
    #[test]
    fn one_signed_snapshot_must_match_every_selected_grant(){
        let a=candidate("45.33.32.1:7443","46.33.32.1","b",7);
        let b=candidate("45.33.32.2:7443","46.33.32.1","c",8);
        let mut d=directory::Directory{schema:1,sequence:1,issued_unix:100,expires_unix:200,
            distribution:"independent".into(),package:"indie".into(),manifest_blake3:"a".repeat(64),
            recipient:"46.33.32.1".parse().unwrap(),peers:Vec::new()};
        for c in [&a,&b]{
            let g=c.approval.direct_wan.as_ref().unwrap();
            d.peers.push(directory::Entry{approval_digest:c.approval.approval_digest.clone(),server:g.server,
                server_cert_blake3:g.server_cert_blake3.clone(),token_blake3:g.token_blake3.clone()});
        }
        for c in [&a,&b]{assert!(directory::select(&d,&c.approval,c.root.as_ref(),&c.token).is_ok());}
        d.peers.pop();
        assert!(directory::select(&d,&b.approval,b.root.as_ref(),&b.token).is_err());
    }
}
