//! Signed independent-content authorization registry and local rollback ledger.
//! The independently provisioned authority is not a store or anti-cheat provider.
use super::{canonical_dir, denied, protected_component, PolicyError};
use crate::valid_hash;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io::{Read, Write}, path::{Path, PathBuf}};

const MAX_FILE: u64 = 2 * 1024 * 1024;
const MAX_GRANTS: usize = 4096;
const MAX_AGE: u64 = 24 * 60 * 60;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    schema: u32,
    sequence: u64,
    issued_unix: u64,
    expires_unix: u64,
    approval_digests: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Version {
    version: u64,
    manifest: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    schema: u32,
    authority: String,
    sequence: u64,
    registry_digest: String,
    observed_unix: u64,
    packages: BTreeMap<String, Version>,
}

fn hex<const N: usize>(s: &str) -> Result<[u8;N], PolicyError> {
    if s.len()!=2*N || !s.is_ascii() { return Err(denied()); }
    let mut out=[0;N];
    for (i,b) in out.iter_mut().enumerate() {
        *b=u8::from_str_radix(&s[2*i..2*i+2],16).map_err(|_| denied())?;
    }
    Ok(out)
}
fn read(path: &Path, max: u64) -> Result<Vec<u8>,PolicyError> {
    if !path.is_absolute() || !fs::symlink_metadata(path)?.is_file()
        || protected_component(path) || protected_component(&path.canonicalize()?) {
        return Err(denied());
    }
    let mut bytes=Vec::new();
    fs::File::open(path)?.take(max+1).read_to_end(&mut bytes)?;
    if bytes.len() as u64>max { return Err(denied()); }
    Ok(bytes)
}
fn env_path(name: &str) -> Result<PathBuf,PolicyError> {
    std::env::var_os(name).map(PathBuf::from).ok_or(PolicyError::Registry)
}
fn verify_registry(bytes:&[u8], sig:&Signature, key:&VerifyingKey, now:u64) -> Result<Registry,PolicyError> {
    if key == &SigningKey::from_bytes(&[42;32]).verifying_key() { return Err(PolicyError::Registry); }
    let mut msg=b"fluxbyte-approval-registry-v1\0".to_vec();
    msg.extend_from_slice(bytes);
    key.verify_strict(&msg,sig).map_err(|_| PolicyError::Registry)?;
    let r:Registry=serde_json::from_slice(bytes).map_err(|_| PolicyError::Registry)?;
    if r.schema!=1 || r.sequence==0 || r.issued_unix>now || r.expires_unix<=now
        || r.expires_unix-r.issued_unix>MAX_AGE || r.approval_digests.len()>MAX_GRANTS
        || r.approval_digests.iter().any(|v| !valid_hash(v)) {
        return Err(PolicyError::Registry);
    }
    Ok(r)
}

impl Ledger {
    fn observe(&mut self, authority:&str, r:&Registry, digest:&str, now:u64) -> Result<(),PolicyError> {
        if self.schema!=1 || self.authority!=authority || self.observed_unix>now
            || r.sequence<self.sequence || (r.sequence==self.sequence && self.registry_digest!=digest)
            || self.packages.len()>MAX_GRANTS {
            return Err(PolicyError::Rollback);
        }
        self.sequence=r.sequence;
        self.registry_digest=digest.into();
        self.observed_unix=now;
        Ok(())
    }
    fn package(&mut self, package:&str, version:u64, digest:&str) -> Result<(),PolicyError> {
        if let Some(old)=self.packages.get(package) {
            if old.version>version || (old.version==version && old.manifest!=digest) {
                return Err(PolicyError::Rollback);
            }
        } else if self.packages.len()>=MAX_GRANTS { return Err(PolicyError::Rollback); }
        self.packages.insert(package.into(),Version{version,manifest:digest.into()});
        Ok(())
    }
    fn save(&self, dir:&Path, path:&Path) -> Result<(),PolicyError> {
        let bytes=serde_json::to_vec(self).map_err(|_| PolicyError::Rollback)?;
        if bytes.len() as u64>MAX_FILE { return Err(PolicyError::Rollback); }
        let mut tmp=tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(&bytes)?;
        tmp.as_file().sync_all()?;
        tmp.persist(path).map_err(|e| e.error)?;
        #[cfg(unix)]
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    }
}

// A crash can leave a lock: fail closed; administrator recovery must first
// verify that no writer is running. Never silently delete a competing lock.
struct Lock(PathBuf);
impl Drop for Lock {
    fn drop(&mut self) { let _=fs::remove_file(&self.0); }
}

pub(super) fn authorize(approval_digest:&str, package:&str, version:u64, manifest:&str, now:u64) -> Result<(),PolicyError> {
    let bytes=read(&env_path("FLUXBYTE_REGISTRY")?,MAX_FILE)?;
    let sig=read(&env_path("FLUXBYTE_REGISTRY_SIGNATURE")?,64)?;
    let sig=Signature::from_bytes(&sig.try_into().map_err(|_| PolicyError::Registry)?);
    let key=read(&env_path("FLUXBYTE_AUTHORITY_KEY")?,64)?;
    let key=std::str::from_utf8(&key).map_err(|_| PolicyError::Registry)?;
    let key=VerifyingKey::from_bytes(&hex::<32>(key)?).map_err(|_| PolicyError::Registry)?;
    let registry=verify_registry(&bytes,&sig,&key,now)?;
    let authority=blake3::hash(&key.to_bytes()).to_hex().to_string();
    let digest=blake3::hash(&bytes).to_hex().to_string();
    let dir=canonical_dir(&env_path("FLUXBYTE_POLICY_STATE")?)?;
    if dir.file_name().and_then(|v| v.to_str())!=Some("fluxbyte-policy-state") { return Err(PolicyError::Rollback); }
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(&dir)?.permissions().mode() & 0o077 != 0 { return Err(PolicyError::Rollback); }
    }
    let lock_path=dir.join("ledger.lock");
    let lock_file=fs::OpenOptions::new().write(true).create_new(true).open(&lock_path)?;
    let _lock=Lock(lock_path);
    drop(lock_file);
    let path=dir.join("ledger.json");
    let mut ledger=match fs::symlink_metadata(&path) {
        Ok(_) => serde_json::from_slice::<Ledger>(&read(&path,MAX_FILE)?).map_err(|_| PolicyError::Rollback)?,
        Err(e) if e.kind()==std::io::ErrorKind::NotFound => Ledger{schema:1,authority:authority.clone(),
            sequence:0,registry_digest:String::new(),observed_unix:0,packages:BTreeMap::new()},
        Err(e) => return Err(e.into()),
    };
    ledger.observe(&authority,&registry,&digest,now)?;
    // Persist even when this approval is revoked: a newer valid registry must
    // not be forgotten simply because it denies the requested package.
    ledger.save(&dir,&path)?;
    if !registry.approval_digests.iter().any(|v| v==approval_digest) { return Err(PolicyError::Registry); }
    ledger.package(package,version,manifest)?;
    ledger.save(&dir,&path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;
    #[test]
    fn signature_expiry_and_rollback() {
        let key=SigningKey::from_bytes(&[23;32]);
        let bytes=br#"{"schema":1,"sequence":2,"issued_unix":100,"expires_unix":200,"approval_digests":[]}"#;
        let mut msg=b"fluxbyte-approval-registry-v1\0".to_vec();msg.extend_from_slice(bytes);
        let sig=key.sign(&msg);
        let r=verify_registry(bytes,&sig,&key.verifying_key(),150).unwrap();
        assert!(verify_registry(bytes,&sig,&key.verifying_key(),200).is_err());
        assert!(verify_registry(b"{}", &sig,&key.verifying_key(),150).is_err());
        let mut l=Ledger{schema:1,authority:"a".into(),sequence:0,registry_digest:String::new(),observed_unix:0,packages:BTreeMap::new()};
        l.observe("a",&r,"hash",150).unwrap();
        assert!(l.observe("a",&r,"changed",150).is_err());
        assert!(l.observe("a",&r,"hash",149).is_err());
        assert!(l.observe("b",&r,"hash",150).is_err());
        let old=Registry{sequence:1,..r};
        assert!(l.observe("a",&old,"old",151).is_err());
        l.package("p",3,"new").unwrap();
        assert!(l.package("p",2,"old").is_err());
        assert!(l.package("p",3,"changed").is_err());
        assert!(l.package("p",3,"new").is_ok());
    }
}
