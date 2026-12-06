//! Cooperative live authorization and exclusive cache sessions for external content.
use super::{canonical_dir, registry, Approval, PolicyError};
use crate::VerifiedManifest;
use std::{fs, path::{Path,PathBuf}, sync::Mutex, time::{Duration,Instant,SystemTime,UNIX_EPOCH}};

const CHECK_INTERVAL: Duration = Duration::from_secs(2);
pub struct CacheSession {
    lock: PathBuf,
}
impl CacheSession {
    /// Cache directory must be independently approved before acquiring this lease.
    /// A sibling lock keeps the content-addressed cache itself free of metadata.
    pub fn acquire(cache:&Path)->Result<Self,PolicyError> {
        let dir=canonical_dir(cache)?;
        if dir.file_name().and_then(|s|s.to_str())!=Some("fluxbyte-cache") {
            return Err(PolicyError::Endpoint);
        }
        let parent=dir.parent().ok_or(PolicyError::Endpoint)?;
        let lock=parent.join(".fluxbyte-cache.session.lock");
        fs::OpenOptions::new().write(true).create_new(true).open(&lock)
            .map_err(|e| if e.kind()==std::io::ErrorKind::AlreadyExists {PolicyError::CacheBusy} else {e.into()})?;
        Ok(Self{lock})
    }
    pub(super) fn check_quota(&self, cache:&Path, reserve:u64, max:u64)->Result<(),PolicyError> {
        let mut total=reserve;
        if total>max {return Err(PolicyError::CacheQuota);}
        for (count,entry) in fs::read_dir(cache)?.enumerate() {
            if count>=crate::MAX_ENTRIES {return Err(PolicyError::Endpoint);}
            let entry=entry?;
            if !entry.file_type()?.is_file() || !entry.file_name().to_str().is_some_and(crate::valid_hash) {
                return Err(PolicyError::Endpoint);
            }
            total=total.checked_add(entry.metadata()?.len()).ok_or(PolicyError::CacheQuota)?;
            if total>max {return Err(PolicyError::CacheQuota);}
        }
        Ok(())
    }
}
impl Drop for CacheSession {
    fn drop(&mut self) { let _=fs::remove_file(&self.lock); }
}

struct CheckState {
    last: Option<Instant>,
    revoked: bool,
}
/// A denied or failed check permanently stops this session. Reopening a
/// session requires a new authorization check, not a UI override.
pub struct LiveApproval<'a> {
    _scope: std::marker::PhantomData<(&'a Approval,&'a VerifiedManifest)>,
    check: SessionCheck,
}
/// Owned, sticky session gate suitable for OS filesystem callbacks.
pub struct SessionCheck {
    approval_digest:String,
    package:String,
    version:u64,
    manifest_digest:String,
    expires_unix:u64,
    state:Mutex<CheckState>,
}
impl<'a> LiveApproval<'a> {
    pub(super) fn new(approval:&'a Approval,manifest:&'a VerifiedManifest)->Self {
        Self{_scope:std::marker::PhantomData,check:SessionCheck::new(approval,manifest)}
    }
    pub fn stopped(&self)->bool { self.check.stopped() }
    pub fn check_now(&self)->Result<(),PolicyError> { self.check.check_now() }
    pub fn into_owned(self)->SessionCheck { self.check }
}
impl SessionCheck {
    fn new(approval:&Approval,manifest:&VerifiedManifest)->Self {
        Self{approval_digest:approval.approval_digest.clone(),package:manifest.0.package.clone(),
            version:manifest.0.version,manifest_digest:approval.manifest_blake3.clone(),
            expires_unix:approval.expires_unix,state:Mutex::new(CheckState{last:None,revoked:false})}
    }
    pub fn stopped(&self)->bool { !self.check(false) }
    pub fn check_now(&self)->Result<(),PolicyError> {
        if self.check(true) {Ok(())} else {Err(PolicyError::Registry)}
    }
    fn check(&self,force:bool)->bool {
        let Ok(mut state)=self.state.lock() else {return false;};
        if state.revoked {return false;}
        let Ok(wall)=SystemTime::now().duration_since(UNIX_EPOCH) else {
            state.revoked=true;return false;
        };
        if wall.as_secs()>=self.expires_unix {
            state.revoked=true;return false;
        }
        let now=Instant::now();
        if !force && state.last.is_some_and(|last| now.duration_since(last)<CHECK_INTERVAL) {
            return true;
        }
        state.last=Some(now);
        if registry::authorize(&self.approval_digest,&self.package,
            self.version,&self.manifest_digest,wall.as_secs()).is_err()
            || !SystemTime::now().duration_since(UNIX_EPOCH).is_ok_and(|after|
                after.as_secs()>=wall.as_secs() && after.as_secs()<self.expires_unix) {
            state.revoked=true;
        }
        !state.revoked
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exclusive_cache_session_and_release() {
        let tmp=tempfile::tempdir().unwrap();
        let dir=tmp.path().join("fluxbyte-cache");
        fs::create_dir(&dir).unwrap();
        let one=CacheSession::acquire(&dir).unwrap();
        assert!(matches!(CacheSession::acquire(&dir),Err(PolicyError::CacheBusy)));
        drop(one);
        assert!(CacheSession::acquire(&dir).is_ok());
        assert_eq!(fs::read_dir(&dir).unwrap().count(),0);
    }
    #[test]
    fn quota_reserves_existing_and_future_payload() {
        let tmp=tempfile::tempdir().unwrap();
        let dir=tmp.path().join("fluxbyte-cache");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join(blake3::hash(b"data").to_hex().to_string()),b"data").unwrap();
        let lease=CacheSession::acquire(&dir).unwrap();
        assert!(lease.check_quota(&dir,4,8).is_ok());
        assert!(matches!(lease.check_quota(&dir,5,8),Err(PolicyError::CacheQuota)));
        assert!(matches!(lease.check_quota(&dir,0,3),Err(PolicyError::CacheQuota)));
        assert!(matches!(lease.check_quota(&dir,u64::MAX,u64::MAX),Err(PolicyError::CacheQuota)));
    }
}
