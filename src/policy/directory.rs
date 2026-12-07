//! Authority-signed, recipient-scoped peer discovery. The directory is only
//! an availability hint: it cannot mint or widen a signed approval.
use super::{registry,canonical_dir,Approval,PolicyError,DirectWanPermit};
use crate::{valid_hash,VerifiedManifest,peer::direct_wan_ip};
use ed25519_dalek::{Signature,SigningKey,VerifyingKey};
use serde::{Deserialize,Serialize};
use std::{collections::{BTreeMap,BTreeSet},fs,io::Write,net::{IpAddr,SocketAddr},path::{Path,PathBuf},sync::atomic::{AtomicBool,Ordering},time::{Instant,Duration}};

pub(super) const MAX_BYTES:u64=128*1024;
const MAX_ENTRIES:usize=16;
const MAX_SCOPES:usize=4096;
const MAX_LEDGER:u64=2*1024*1024;
const MAX_AGE:u64=300;
pub(super) const DOMAIN:&[u8]=b"fluxbyte-peer-directory-v1\0";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope { directory:String, signature:String }
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Directory {
    pub(super) schema:u32, pub(super) sequence:u64, pub(super) issued_unix:u64, pub(super) expires_unix:u64,
    pub(super) distribution:String, pub(super) package:String, pub(super) manifest_blake3:String, pub(super) recipient:IpAddr,
    pub(super) peers:Vec<Entry>,
}
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    pub(super) approval_digest:String, pub(super) server:SocketAddr, pub(super) server_cert_blake3:String, pub(super) token_blake3:String,
}
fn deny()->PolicyError{PolicyError::Registry}
pub(super) fn verify(bytes:&[u8],sig:&Signature,key:&VerifyingKey,now:u64)->Result<Directory,PolicyError>{
    if bytes.len() as u64>MAX_BYTES || key==&SigningKey::from_bytes(&[42;32]).verifying_key(){return Err(deny());}
    let mut signed=DOMAIN.to_vec();signed.extend_from_slice(bytes);
    key.verify_strict(&signed,sig).map_err(|_|deny())?;
    let d:Directory=serde_json::from_slice(bytes).map_err(|_|deny())?;
    if d.schema!=1||d.sequence==0||d.issued_unix>now||d.expires_unix<=now
        ||d.expires_unix-d.issued_unix>MAX_AGE||d.distribution!="independent"
        ||d.package.is_empty()||d.package.len()>128||!valid_hash(&d.manifest_blake3)
        ||!direct_wan_ip(d.recipient)||d.peers.len()>MAX_ENTRIES{return Err(deny());}
    let mut grants=BTreeSet::new();let mut endpoints=BTreeSet::new();
    for e in &d.peers{
        if !valid_hash(&e.approval_digest)||!valid_hash(&e.server_cert_blake3)||!valid_hash(&e.token_blake3)
            ||e.server.port()==0||!direct_wan_ip(e.server.ip())||e.server.ip()==d.recipient
            ||!grants.insert(&e.approval_digest)||!endpoints.insert(e.server){return Err(deny());}
    }
    Ok(d)
}
pub(super) fn parse_envelope(bytes:&[u8])->Result<(Vec<u8>,Signature),PolicyError>{
    if bytes.len() as u64>MAX_BYTES*4{return Err(deny());}
    let envelope:Envelope=serde_json::from_slice(bytes).map_err(|_|deny())?;
    if envelope.directory.len() as u64>MAX_BYTES{return Err(deny());}
    Ok((envelope.directory.into_bytes(),Signature::from_bytes(&registry::hex::<64>(&envelope.signature)?)))
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation{sequence:u64,digest:String}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger{schema:u32,authority:String,observed_unix:u64,scopes:BTreeMap<String,Observation>}
impl Ledger{
    fn fresh(authority:&str)->Self{Self{schema:1,authority:authority.into(),observed_unix:0,scopes:BTreeMap::new()}}
    fn observe(&mut self,authority:&str,scope:&str,sequence:u64,digest:&str,now:u64)->Result<(),PolicyError>{
        if self.schema!=1||self.authority!=authority||self.observed_unix>now||self.scopes.len()>MAX_SCOPES
            ||self.scopes.values().any(|o|o.sequence==0||!valid_hash(&o.digest)){return Err(PolicyError::Rollback);}
        if let Some(old)=self.scopes.get(scope){
            if sequence<old.sequence||(sequence==old.sequence&&old.digest!=digest){return Err(PolicyError::Rollback);}
        }else if self.scopes.len()>=MAX_SCOPES{return Err(PolicyError::Rollback);}
        self.observed_unix=now;
        self.scopes.insert(scope.into(),Observation{sequence,digest:digest.into()});Ok(())
    }
}
struct Lock(PathBuf);
impl Drop for Lock{fn drop(&mut self){let _=fs::remove_file(&self.0);}}
pub(super) fn persist_observation(dir:&Path,authority:&str,scope:&str,sequence:u64,digest:&str,now:u64)->Result<(),PolicyError>{
    let lock=dir.join("peer-directory.lock");
    let file=fs::OpenOptions::new().write(true).create_new(true).open(&lock)?;
    let _lock=Lock(lock);drop(file);
    let path=dir.join("peer-directory-ledger.json");
    let mut ledger=match fs::symlink_metadata(&path){
        Ok(_)=>serde_json::from_slice::<Ledger>(&registry::read(&path,MAX_LEDGER)?).map_err(|_|PolicyError::Rollback)?,
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ledger::fresh(authority),
        Err(e)=>return Err(e.into()),
    };
    ledger.observe(authority,scope,sequence,digest,now)?;
    let bytes=serde_json::to_vec(&ledger).map_err(|_|PolicyError::Rollback)?;
    if bytes.len() as u64>MAX_LEDGER{return Err(PolicyError::Rollback);}
    let mut tmp=tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(&bytes)?;tmp.as_file().sync_all()?;
    tmp.persist(&path).map_err(|e|e.error)?;
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}
pub(super) fn scope(d:&Directory)->String{
    let mut h=blake3::Hasher::new();
    h.update(b"fluxbyte-directory-scope-v1\0");
    h.update(&(d.package.len() as u64).to_be_bytes());h.update(d.package.as_bytes());
    h.update(d.manifest_blake3.as_bytes());h.update(d.recipient.to_string().as_bytes());
    h.finalize().to_hex().to_string()
}
pub(super) fn match_scope(d:&Directory,approval:&Approval)->Result<(),PolicyError>{
    let g=approval.direct_wan.as_ref().ok_or_else(deny)?;
    if d.package!=approval.package||d.manifest_blake3!=approval.manifest_blake3||d.recipient!=g.recipient
        ||approval.operation!="peer-fetch"||approval.distribution!="independent"||!approval.redistribution_authorized{return Err(deny());}
    Ok(())
}
pub(super) fn select(d:&Directory,approval:&Approval,cert:&[u8],token:&[u8;32])->Result<DirectWanPermit,PolicyError>{
    match_scope(d,approval)?;
    let e=d.peers.iter().find(|e|e.approval_digest==approval.approval_digest).ok_or_else(deny)?;
    let g=approval.direct_wan.as_ref().ok_or_else(deny)?;
    if e.server!=g.server||e.server_cert_blake3!=g.server_cert_blake3||e.token_blake3!=g.token_blake3{return Err(deny());}
    approval.direct_wan_pairing(e.server,None,cert,token,false)
}

/// A discovered endpoint remains usable only until its signed short lifetime.
/// This gate is sticky; clock rollback or expiry never resumes a session.
pub struct DiscoveredPeer{
    permit:DirectWanPermit, observed_unix:u64, expires_unix:u64,
    deadline:Instant, stopped:AtomicBool,
}
impl DiscoveredPeer{
    pub fn permit(&self)->&DirectWanPermit{&self.permit}
    pub fn endpoint(&self)->SocketAddr{self.permit.server}
    pub fn stopped(&self)->bool{
        if self.stopped.load(Ordering::Acquire){return true;}
        if Instant::now()>=self.deadline||!registry::now_unix().is_ok_and(|n|n>=self.observed_unix&&n<self.expires_unix){
            self.stopped.store(true,Ordering::Release);
        }
        self.stopped.load(Ordering::Acquire)
    }
}
/// Explicit operator-provisioned HTTPS directory; no credentials, redirect,
/// peer-provided URLs, background requests or fallback to stale snapshots.
#[allow(clippy::too_many_arguments)]
pub(super) fn discover(approval:&Approval,manifest:&VerifiedManifest,bytes:&[u8],publisher:&VerifyingKey,
    cache:&Path,budget:u64,cert:&[u8],token:&[u8;32])->Result<DiscoveredPeer,PolicyError>{
    // Before any directory request, require a full signed current approval.
    let g=approval.direct_wan.as_ref().ok_or_else(deny)?;
    approval.direct_wan_pairing(g.server,None,cert,token,false)?;
    approval.authorize(manifest,bytes,publisher,"peer-fetch",cache,budget)?;
    let (d,observed)=load_directory(approval)?;
    let permit=select(&d,approval,cert,token)?;
    approval.authorize(manifest,bytes,publisher,"peer-fetch",cache,budget)?;
    discovered(permit,&d,observed)
}

// A single authenticated snapshot is shared across every group source.
pub(super) fn load_directory(approval:&Approval)->Result<(Directory,u64),PolicyError>{
    let url=std::env::var("FLUXBYTE_PEER_DIRECTORY_URL").map_err(|_|deny())?;
    let before=registry::now_unix()?;
    let envelope=registry::fetch_directory(registry::endpoint(&url)?,MAX_BYTES*4)?;
    let (raw,sig)=parse_envelope(&envelope)?;
    let key=registry::read(&registry::env_path("FLUXBYTE_AUTHORITY_KEY")?,64)?;
    let key=VerifyingKey::from_bytes(&registry::hex::<32>(std::str::from_utf8(&key).map_err(|_|deny())?)?).map_err(|_|deny())?;
    let now=registry::now_unix()?;
    if now<before{return Err(PolicyError::Rollback);}
    let d=verify(&raw,&sig,&key,now)?;
    match_scope(&d,approval)?;
    let dir=canonical_dir(&registry::env_path("FLUXBYTE_POLICY_STATE")?)?;
    if dir.file_name().and_then(|v|v.to_str())!=Some("fluxbyte-policy-state"){return Err(PolicyError::Rollback);}
    #[cfg(unix)]{
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(&dir)?.permissions().mode()&0o077!=0{return Err(PolicyError::Rollback);}
    }
    // Observe even an empty directory or one omitting our grant before denying.
    let authority=blake3::hash(&key.to_bytes()).to_hex().to_string();
    let digest=blake3::hash(&raw).to_hex().to_string();
    persist_observation(&dir,&authority,&scope(&d),d.sequence,&digest,now)?;
    let after=registry::now_unix()?;
    if after<now||after>=d.expires_unix{return Err(deny());}
    Ok((d,after))
}
pub(super) fn discovered(permit:DirectWanPermit,d:&Directory,observed:u64)->Result<DiscoveredPeer,PolicyError>{
    let after=registry::now_unix()?;
    if after<observed||after>=d.expires_unix{return Err(deny());}
    Ok(DiscoveredPeer{permit,observed_unix:after,expires_unix:d.expires_unix,
        deadline:Instant::now()+Duration::from_secs(d.expires_unix-after),stopped:AtomicBool::new(false)})
}

#[cfg(test)]
mod tests{
    use super::*;
    use ed25519_dalek::Signer;
    use serde_json::{json,Value};
    fn fixture()->Value{json!({"schema":1,"sequence":7,"issued_unix":100,"expires_unix":200,
        "distribution":"independent","package":"indie","manifest_blake3":"a".repeat(64),"recipient":"46.33.32.1",
        "peers":[{"approval_digest":"b".repeat(64),"server":"45.33.32.1:7443",
            "server_cert_blake3":"c".repeat(64),"token_blake3":"d".repeat(64)}]})}
    fn signed(v:&Value)->(Vec<u8>,Signature,VerifyingKey){
        let k=SigningKey::from_bytes(&[21;32]);let bytes=serde_json::to_vec(v).unwrap();
        let mut msg=DOMAIN.to_vec();msg.extend_from_slice(&bytes);
        (bytes,k.sign(&msg),k.verifying_key())
    }
    #[test]
    fn strict_signed_directory_rejects_tamper_expiry_wrong_authority_and_public_scope_errors(){
        let (raw,sig,key)=signed(&fixture());
        assert!(verify(&raw,&sig,&key,150).is_ok());
        assert!(verify(&raw,&sig,&key,200).is_err());
        assert!(verify(&raw,&sig,&SigningKey::from_bytes(&[22;32]).verifying_key(),150).is_err());
        assert!(verify(b"{}",&sig,&key,150).is_err());
        for (field,value) in [("distribution",json!("steam")),("expires_unix",json!(401)),("recipient",json!("127.0.0.1")),("issued_unix",json!(151))]{
            let mut v=fixture();v[field]=value;let (raw,sig,key)=signed(&v);
            assert!(verify(&raw,&sig,&key,150).is_err());
        }
        let mut v=fixture();v["peers"][0]["server"]=json!("192.168.1.1:7443");
        let (raw,sig,key)=signed(&v);assert!(verify(&raw,&sig,&key,150).is_err());
        let mut v=fixture();let duplicate=v["peers"][0].clone();v["peers"].as_array_mut().unwrap().push(duplicate);
        let (raw,sig,key)=signed(&v);assert!(verify(&raw,&sig,&key,150).is_err());
    }
    #[test]
    fn directory_only_matches_the_exact_registry_bound_pairing(){
        let cert=b"test leaf";let token=[7;32];
        let cert_hash=blake3::hash(cert).to_hex().to_string();
        let token_hash=blake3::hash(&token).to_hex().to_string();
        let mut p:Approval=serde_json::from_value(json!({
            "schema":1,"distribution":"independent","package":"indie","manifest_blake3":"a".repeat(64),
            "publisher_key_blake3":"e".repeat(64),"expires_unix":500,"operation":"peer-fetch","max_bytes":4096,
            "max_cache_bytes":8192,"cache_dir":"unused","origins":[],"peer_endpoints":["45.33.32.1:7443","46.33.32.1"],
            "redistribution_authorized":true,"direct_wan":{"server":"45.33.32.1:7443","recipient":"46.33.32.1",
                "server_cert_blake3":cert_hash,"token_blake3":token_hash},"index_hash":null,"mount_target":null
        })).unwrap();
        p.approval_digest="b".repeat(64);
        let mut value=fixture();
        value["peers"][0]["server_cert_blake3"]=json!(cert_hash);
        value["peers"][0]["token_blake3"]=json!(token_hash);
        let d:Directory=serde_json::from_value(value.clone()).unwrap();
        assert!(select(&d,&p,cert,&token).is_ok());
        assert!(select(&d,&p,b"wrong",&token).is_err());
        assert!(select(&d,&p,cert,&[8;32]).is_err());
        for (field,wrong) in [("package",json!("other")),("manifest_blake3",json!("f".repeat(64))),("recipient",json!("46.33.32.2")),("peers",json!([]))]{
            let mut v=value.clone();v[field]=wrong;
            assert!(select(&serde_json::from_value(v).unwrap(),&p,cert,&token).is_err());
        }
        for (field,wrong) in [("approval_digest",json!("f".repeat(64))),("server",json!("45.33.32.2:7443")),("server_cert_blake3",json!("f".repeat(64))),("token_blake3",json!("f".repeat(64)))]{
            let mut v=value.clone();v["peers"][0][field]=wrong;
            assert!(select(&serde_json::from_value(v).unwrap(),&p,cert,&token).is_err());
        }
        p.distribution="steam".into();
        assert!(select(&d,&p,cert,&token).is_err());
        p.distribution="independent".into();p.direct_wan=None;
        assert!(select(&d,&p,cert,&token).is_err());
    }
    #[test]
    fn expired_discovered_peer_is_sticky(){
        let now=registry::now_unix().unwrap();
        let peer=DiscoveredPeer{permit:DirectWanPermit{
            server:"45.33.32.1:7443".parse().unwrap(),recipient:"46.33.32.1".parse().unwrap(),
            server_cert_blake3:"a".repeat(64),token_blake3:"b".repeat(64),serving:false},
            observed_unix:now,expires_unix:now+300,deadline:Instant::now(),stopped:AtomicBool::new(false)};
        assert!(peer.stopped());
        assert!(peer.stopped.load(Ordering::Acquire));
        assert!(peer.stopped());
    }
    #[test]
    fn envelope_bounds_and_exact_signed_bytes(){
        let (raw,sig,key)=signed(&fixture());
        let hex=sig.to_bytes().iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join("");
        let mut e=json!({"directory":String::from_utf8(raw.clone()).unwrap(),"signature":hex});
        let (decoded,signature)=parse_envelope(&serde_json::to_vec(&e).unwrap()).unwrap();
        assert_eq!(decoded,raw);
        assert!(verify(&decoded,&signature,&key,150).is_ok());
        e["unexpected"]=json!(true);
        assert!(parse_envelope(&serde_json::to_vec(&e).unwrap()).is_err());
        assert!(parse_envelope(&vec![0;MAX_BYTES as usize*4+1]).is_err());
    }
    #[test]
    fn durable_sequence_rejects_rollback_equivocation_clock_and_authority_change(){
        let dir=tempfile::tempdir().unwrap();let scope="a".repeat(64);let hash="b".repeat(64);let other="c".repeat(64);
        persist_observation(dir.path(),"authority",&scope,8,&hash,150).unwrap();
        persist_observation(dir.path(),"authority",&scope,8,&hash,151).unwrap();
        assert!(persist_observation(dir.path(),"authority",&scope,7,&hash,152).is_err());
        assert!(persist_observation(dir.path(),"authority",&scope,8,&other,152).is_err());
        assert!(persist_observation(dir.path(),"authority",&scope,9,&other,149).is_err());
        assert!(persist_observation(dir.path(),"other",&scope,9,&other,152).is_err());
        persist_observation(dir.path(),"authority",&scope,9,&other,152).unwrap();
        assert!(persist_observation(dir.path(),"authority",&scope,8,&hash,153).is_err());
    }
}
