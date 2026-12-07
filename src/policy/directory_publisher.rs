//! Offline authority-side directory publication. No listeners, registration
//! endpoint, automatic reachability probes or production signing service.
use super::{directory::{self,Directory,Entry},registry,canonical_dir,Approval,PolicyError};
use crate::{valid_hash,VerifiedManifest,peer::direct_wan_ip};
use ed25519_dalek::{Signature,Signer,SigningKey,VerifyingKey};
use std::{fs,io::Write,path::{Path,PathBuf}};
use zeroize::Zeroizing;

fn deny()->PolicyError{PolicyError::Registry}
struct PublishLock(PathBuf);
impl Drop for PublishLock{fn drop(&mut self){let _=fs::remove_file(&self.0);}}
fn hex_bytes(bytes:&[u8])->String{bytes.iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join("")}

fn pairing(fetch:&Approval,serve:&Approval,manifest:&VerifiedManifest,bytes:&[u8],publisher:&VerifyingKey,
    sequence:u64,now:u64,registry_expiry:u64)->Result<Directory,PolicyError>{
    fetch.check(manifest,bytes,publisher,"peer-fetch",0,now)?;
    serve.check(manifest,bytes,publisher,"peer-serve",0,now)?;
    let f=fetch.direct_wan.as_ref().ok_or_else(deny)?;
    let s=serve.direct_wan.as_ref().ok_or_else(deny)?;
    if f.server!=s.server||f.recipient!=s.recipient||f.server_cert_blake3!=s.server_cert_blake3
        ||f.token_blake3!=s.token_blake3||f.server.port()==0||!direct_wan_ip(f.server.ip())
        ||!direct_wan_ip(f.recipient)||f.server.ip()==f.recipient
        ||!valid_hash(&f.server_cert_blake3)||!valid_hash(&f.token_blake3)
        ||!valid_hash(&fetch.approval_digest)||!valid_hash(&serve.approval_digest)
        ||fetch.approval_digest==serve.approval_digest||sequence==0{return Err(deny());}
    for approval in [fetch,serve]{
        approval.peer(&f.server.to_string())?;
        approval.peer(&f.recipient.to_string())?;
    }
    let expires_unix=now.checked_add(300).ok_or_else(deny)?.min(registry_expiry)
        .min(fetch.expires_unix).min(serve.expires_unix);
    if expires_unix<=now{return Err(deny());}
    Ok(Directory{schema:1,sequence,issued_unix:now,expires_unix,distribution:"independent".into(),
        package:fetch.package.clone(),manifest_blake3:fetch.manifest_blake3.clone(),recipient:f.recipient,
        peers:vec![Entry{approval_digest:fetch.approval_digest.clone(),server:f.server,
            server_cert_blake3:f.server_cert_blake3.clone(),token_blake3:f.token_blake3.clone()}]})
}
fn envelope(d:&Directory,key:&SigningKey,now:u64)->Result<(Vec<u8>,String),PolicyError>{
    let raw=serde_json::to_vec(d).map_err(|_|deny())?;
    let mut message=directory::DOMAIN.to_vec();message.extend_from_slice(&raw);
    let sig=key.sign(&message);
    directory::verify(&raw,&sig,&key.verifying_key(),now)?;
    let digest=blake3::hash(&raw).to_hex().to_string();
    let value=serde_json::json!({"directory":String::from_utf8(raw).map_err(|_|deny())?,
        "signature":hex_bytes(&sig.to_bytes())});
    Ok((serde_json::to_vec(&value).map_err(|_|deny())?,digest))
}
fn private(path:&Path)->Result<(),PolicyError>{
    #[cfg(unix)]{
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(path)?.permissions().mode()&0o077!=0{return Err(deny());}
    }
    #[cfg(not(unix))]
    let _=path;
    Ok(())
}

/// Offline, explicit authority operator operation. It never contacts peers
/// or a registry endpoint. Both exact grants must be independently reviewed,
/// current and listed in the locally provisioned signed registry.
#[allow(clippy::too_many_arguments)]
pub fn publish_directory(manifest_path:&Path,manifest_sig:&Signature,publisher:&VerifyingKey,
    package:&str,min_version:u64,fetch_path:&Path,serve_path:&Path,registry_path:&Path,
    registry_sig_path:&Path,seed_path:&Path,authority_path:&Path,state:&Path,sequence:u64)
    ->Result<PathBuf,PolicyError>{
    let dir=canonical_dir(state)?;
    if dir.file_name().and_then(|s|s.to_str())!=Some("fluxbyte-directory-publisher-state"){return Err(deny());}
    private(&dir)?;
    let lock=dir.join("publisher.lock");
    let file=fs::OpenOptions::new().write(true).create_new(true).open(&lock)?;
    let _lock=PublishLock(lock);drop(file);
    let bytes=registry::read(manifest_path,crate::MAX_MANIFEST as u64)?;
    let manifest=VerifiedManifest::verify(&bytes,manifest_sig,publisher,package,min_version).map_err(|_|deny())?;
    let fetch=Approval::load_path(fetch_path)?;
    let serve=Approval::load_path(serve_path)?;
    let authority=registry::read(authority_path,64)?;
    let authority=VerifyingKey::from_bytes(&registry::hex::<32>(std::str::from_utf8(&authority).map_err(|_|deny())?)?).map_err(|_|deny())?;
    // A raw seed file, not a command-line secret; never print or persist it.
    private(seed_path)?;
    let seed=Zeroizing::new(registry::read(seed_path,32)?);
    let seed=<&[u8;32]>::try_from(seed.as_slice()).map_err(|_|deny())?;
    if seed.iter().all(|b|*b==0){return Err(deny());}
    let signing=SigningKey::from_bytes(seed);
    if signing.verifying_key()!=authority||authority==SigningKey::from_bytes(&[42;32]).verifying_key(){return Err(deny());}
    let raw_registry=registry::read(registry_path,2*1024*1024)?;
    let raw_sig=registry::read(registry_sig_path,64)?;
    let sig=Signature::from_bytes(&raw_sig.try_into().map_err(|_|deny())?);
    let now=registry::now_unix()?;
    let (registry_seq,registry_expiry,allowed)=registry::publication_registry(&raw_registry,&sig,&authority,now,
        &fetch.approval_digest,&serve.approval_digest)?;
    let authority_digest=blake3::hash(&authority.to_bytes()).to_hex().to_string();
    // Record newer valid revocations even if no directory will be published.
    directory::persist_observation(&dir,&authority_digest,"registry-v1",registry_seq,
        &blake3::hash(&raw_registry).to_hex().to_string(),now)?;
    if !allowed{return Err(deny());}
    let d=pairing(&fetch,&serve,&manifest,&bytes,publisher,sequence,now,registry_expiry)?;
    let (encoded,digest)=envelope(&d,&signing,now)?;
    let scope=directory::scope(&d);
    let target=dir.join(format!("directory-{scope}.json"));
    match fs::symlink_metadata(&target){
        Ok(m) if !m.is_file()=>return Err(deny()),
        Ok(_)=>{},
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
        Err(e)=>return Err(e.into()),
    }
    let after=registry::now_unix()?;
    if after<now||after>=d.expires_unix{return Err(deny());}
    // Advance publication ledger first. A crash may require a higher next
    // sequence, but must never permit signing an older conflicting directory.
    directory::persist_observation(&dir,&authority_digest,&scope,sequence,&digest,after)?;
    let mut tmp=tempfile::NamedTempFile::new_in(&dir)?;
    tmp.write_all(&encoded)?;tmp.as_file().sync_all()?;
    tmp.persist(&target).map_err(|e|e.error)?;
    #[cfg(unix)]
    fs::File::open(&dir)?.sync_all()?;
    Ok(target)
}

#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::json;
    fn grants()->(Approval,Approval,VerifiedManifest,Vec<u8>,VerifyingKey){
        let publisher=SigningKey::from_bytes(&[23;32]);
        let raw=serde_json::to_vec(&json!({"schema":1,"package":"indie","version":1,
            "chunks":[{"hash":"a".repeat(64),"size":4,"startup":true}]})).unwrap();
        let mut message=b"fluxbyte-manifest-v1\0".to_vec();message.extend_from_slice(&raw);
        let m=VerifiedManifest::verify(&raw,&publisher.sign(&message),&publisher.verifying_key(),"indie",1).unwrap();
        let make=|operation:&str,digest:&str| {
            let mut a:Approval=serde_json::from_value(json!({"schema":1,"distribution":"independent","package":"indie",
                "manifest_blake3":blake3::hash(&raw).to_hex().to_string(),
                "publisher_key_blake3":blake3::hash(&publisher.verifying_key().to_bytes()).to_hex().to_string(),
                "expires_unix":500,"operation":operation,"max_bytes":4,"max_cache_bytes":8,"cache_dir":"unused",
                "origins":[],"peer_endpoints":["45.33.32.1:7443","46.33.32.1"],"redistribution_authorized":true,
                "direct_wan":{"server":"45.33.32.1:7443","recipient":"46.33.32.1",
                "server_cert_blake3":"c".repeat(64),"token_blake3":"d".repeat(64)},
                "index_hash":null,"mount_target":null})).unwrap();
            a.approval_digest=digest.repeat(64);a
        };
        (make("peer-fetch","e"),make("peer-serve","f"),m,raw.clone(),publisher.verifying_key())
    }
    #[test]
    fn paired_grants_produce_consumer_compatible_short_lived_signature(){
        let (fetch,serve,m,raw,publisher)=grants();
        let d=pairing(&fetch,&serve,&m,&raw,&publisher,1,100,250).unwrap();
        assert_eq!(d.expires_unix,250);
        assert_eq!(d.peers[0].approval_digest,fetch.approval_digest);
        let key=SigningKey::from_bytes(&[24;32]);
        let (bytes,_)=envelope(&d,&key,100).unwrap();
        let value:serde_json::Value=serde_json::from_slice(&bytes).unwrap();
        let raw=value["directory"].as_str().unwrap().as_bytes();
        let sig=Signature::from_bytes(&registry::hex::<64>(value["signature"].as_str().unwrap()).unwrap());
        assert!(directory::verify(raw,&sig,&key.verifying_key(),249).is_ok());
        assert!(directory::verify(raw,&sig,&key.verifying_key(),250).is_err());
        assert!(envelope(&d,&SigningKey::from_bytes(&[42;32]),100).is_err());
    }
    #[test]
    fn actual_offline_publication_denies_revoked_grants_and_older_registry(){
        fn put(path:&Path,bytes:&[u8]){
            fs::write(path,bytes).unwrap();
            #[cfg(unix)]{
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        let tmp=tempfile::tempdir().unwrap();
        let state=tmp.path().join("fluxbyte-directory-publisher-state");
        fs::create_dir(&state).unwrap();
        #[cfg(unix)]{
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&state,fs::Permissions::from_mode(0o700)).unwrap();
        }
        let publisher=SigningKey::from_bytes(&[23;32]);
        let authority=SigningKey::from_bytes(&[24;32]);
        let manifest=serde_json::to_vec(&json!({"schema":1,"package":"indie","version":1,
            "chunks":[{"hash":"a".repeat(64),"size":4,"startup":true}]})).unwrap();
        let mut message=b"fluxbyte-manifest-v1\0".to_vec();message.extend_from_slice(&manifest);
        let manifest_sig=publisher.sign(&message);
        let m=tmp.path().join("manifest.json");put(&m,&manifest);
        let now=registry::now_unix().unwrap();
        let grant=|operation:&str|serde_json::to_vec(&json!({"schema":1,"distribution":"independent","package":"indie",
            "manifest_blake3":blake3::hash(&manifest).to_hex().to_string(),
            "publisher_key_blake3":blake3::hash(&publisher.verifying_key().to_bytes()).to_hex().to_string(),
            "expires_unix":now+600,"operation":operation,"max_bytes":4,"max_cache_bytes":8,"cache_dir":"unused",
            "origins":[],"peer_endpoints":["45.33.32.1:7443","46.33.32.1"],"redistribution_authorized":true,
            "direct_wan":{"server":"45.33.32.1:7443","recipient":"46.33.32.1",
                "server_cert_blake3":"c".repeat(64),"token_blake3":"d".repeat(64)},
            "index_hash":null,"mount_target":null})).unwrap();
        let fetch=grant("peer-fetch");let serve=grant("peer-serve");
        let f=tmp.path().join("fetch.json");let s=tmp.path().join("serve.json");
        put(&f,&fetch);put(&s,&serve);
        let seed=tmp.path().join("authority.seed");put(&seed,&[24;32]);
        let public=tmp.path().join("authority.pub");put(&public,hex_bytes(&authority.verifying_key().to_bytes()).as_bytes());
        let reg=tmp.path().join("registry.json");let sig=tmp.path().join("registry.sig");
        let write_registry=|sequence:u64,allowed:bool|{
            let grants=if allowed{vec![blake3::hash(&fetch).to_hex().to_string(),blake3::hash(&serve).to_hex().to_string()]}else{vec![blake3::hash(&fetch).to_hex().to_string()]};
            let raw=serde_json::to_vec(&json!({"schema":1,"sequence":sequence,"issued_unix":now,
                "expires_unix":now+240,"approval_digests":grants})).unwrap();
            let mut message=b"fluxbyte-approval-registry-v1\0".to_vec();message.extend_from_slice(&raw);
            put(&reg,&raw);put(&sig,&authority.sign(&message).to_bytes());
        };
        let publish=|sequence|publish_directory(&m,&manifest_sig,&publisher.verifying_key(),"indie",1,
            &f,&s,&reg,&sig,&seed,&public,&state,sequence);
        write_registry(1,true);
        let output=publish(7).unwrap();let before=fs::read(&output).unwrap();
        let e:serde_json::Value=serde_json::from_slice(&before).unwrap();
        let raw=e["directory"].as_str().unwrap().as_bytes();
        let signature=Signature::from_bytes(&registry::hex::<64>(e["signature"].as_str().unwrap()).unwrap());
        let d=directory::verify(raw,&signature,&authority.verifying_key(),registry::now_unix().unwrap()).unwrap();
        assert_eq!(d.peers.len(),1);assert_eq!(d.sequence,7);assert!(d.expires_unix<=now+240);
        assert!(publish(6).is_err());
        write_registry(2,false);assert!(publish(8).is_err());
        write_registry(1,true);assert!(publish(9).is_err());
        assert_eq!(fs::read(output).unwrap(),before);
    }
    #[test]
    fn mismatched_or_protected_grants_cannot_be_published(){
        let (fetch,mut serve,m,raw,publisher)=grants();
        serve.direct_wan.as_mut().unwrap().token_blake3="0".repeat(64);
        assert!(pairing(&fetch,&serve,&m,&raw,&publisher,1,100,250).is_err());
        serve.direct_wan.as_mut().unwrap().token_blake3="d".repeat(64);
        serve.redistribution_authorized=false;
        assert!(pairing(&fetch,&serve,&m,&raw,&publisher,1,100,250).is_err());
        serve.redistribution_authorized=true;serve.distribution="steam".into();
        assert!(pairing(&fetch,&serve,&m,&raw,&publisher,1,100,250).is_err());
        serve.distribution="independent".into();serve.expires_unix=100;
        assert!(pairing(&fetch,&serve,&m,&raw,&publisher,1,100,250).is_err());
    }
}
