//! Local, fail-closed authorization for external CLI content.
//! An approval is a local operator review record, NOT a platform license,
//! an entitlement token, or proof of publisher permission.
mod registry;
mod directory;
mod directory_publisher;
mod directory_service;
mod directory_group;
pub use directory_group::{deliver_directory_group,DirectoryGroupConfig};
pub use directory_service::{serve_directory,DirectoryServiceConfig};
pub use directory_publisher::publish_directory;
pub use directory::DiscoveredPeer;
mod live;
pub use live::{CacheSession, LiveApproval, SessionCheck};
use crate::{valid_hash, VerifiedManifest};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::Deserialize;
use std::{fs, io::{self, Read}, path::Path, time::{SystemTime, UNIX_EPOCH}};
use thiserror::Error;

const MAX_APPROVAL: u64 = 64 * 1024;
const MAX_VALIDITY: u64 = 30 * 24 * 60 * 60;
#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("external content denied: local independent-content approval required")]
    Missing,
    #[error("external content denied: invalid, expired or mismatched approval")]
    Denied,
    #[error("external content denied: unapproved source or destination")]
    Endpoint,
    #[error("external content denied: missing, invalid, expired or revoked signed registry grant")]
    Registry,
    #[error("external content denied: authorization or package rollback detected")]
    Rollback,
    #[error("external cache is already in use; close the other session")]
    CacheBusy,
    #[error("external cache payload quota exceeded")]
    CacheQuota,
    #[error(transparent)]
    Io(#[from] io::Error),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    #[serde(skip)]
    approval_digest: String,
    schema: u32,
    distribution: String,
    package: String,
    manifest_blake3: String,
    publisher_key_blake3: String,
    expires_unix: u64,
    operation: String,
    max_bytes: u64,
    max_cache_bytes: u64,
    cache_dir: String,
    origins: Vec<String>,
    peer_endpoints: Vec<String>,
    redistribution_authorized: bool,
    #[serde(default)]
    direct_wan: Option<DirectWanGrant>,
    index_hash: Option<String>,
    mount_target: Option<String>,
}

/// Optional signed-registry-bound pairing. No wildcard, DNS discovery or
/// shared global credential. Both operators must independently provision it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectWanGrant {
    server: std::net::SocketAddr,
    recipient: std::net::IpAddr,
    server_cert_blake3: String,
    token_blake3: String,
}
/// Opaque pairing issued only after the signed local approval matches.
pub struct DirectWanPermit {
    pub(crate) server: std::net::SocketAddr,
    pub(crate) recipient: std::net::IpAddr,
    pub(crate) server_cert_blake3: String,
    pub(crate) token_blake3: String,
    pub(crate) serving: bool,
}
fn denied() -> PolicyError { PolicyError::Denied }
fn protected_component(path: &Path) -> bool {
    path.components().any(|c| {
        let s = c.as_os_str().to_string_lossy().to_ascii_lowercase();
        matches!(s.as_str(), "steam" | "steamapps" | "steam library" | "steamlibrary" |
            "epic games" | "epicgames" | "epicgameslauncher" | "riot games" | "riot vanguard" |
            "battle.net" | "blizzard entertainment" | "ubisoft" | "ubisoft game launcher" |
            "ea games" | "ea app" | "electronic arts" | "windowsapps" | "xboxgames" |
            "gog galaxy" | "rockstar games" | "easyanticheat" | "battleye")
    })
}
fn canonical_dir(path: &Path) -> Result<std::path::PathBuf, PolicyError> {
    if !path.is_absolute() || !fs::symlink_metadata(path)?.is_dir() || protected_component(path) {
        return Err(PolicyError::Endpoint);
    }
    let resolved = path.canonicalize()?;
    if protected_component(&resolved) { return Err(PolicyError::Endpoint); }
    Ok(resolved)
}

impl Approval {
    /// Load only an explicitly selected local approval file. The signed registry
    /// can be separately provisioned for opt-in HTTPS retrieval.
    pub fn load() -> Result<Self, PolicyError> {
        let path = std::env::var_os("FLUXBYTE_APPROVAL").ok_or(PolicyError::Missing)?;
        Self::load_path(Path::new(&path))
    }
    fn load_path(path:&Path)->Result<Self,PolicyError>{
        if !path.is_absolute() || !fs::symlink_metadata(path)?.is_file() || protected_component(path) {
            return Err(denied());
        }
        if protected_component(&path.canonicalize()?) { return Err(denied()); }
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            if fs::metadata(path)?.permissions().mode() & 0o077 != 0 { return Err(denied()); }
        }
        let mut bytes = Vec::new();
        fs::File::open(path)?.take(MAX_APPROVAL+1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_APPROVAL { return Err(denied()); }
        let mut approval: Self = serde_json::from_slice(&bytes).map_err(|_| denied())?;
        approval.approval_digest = blake3::hash(&bytes).to_hex().to_string();
        Ok(approval)
    }

    pub fn authorize(&self, manifest: &VerifiedManifest, bytes: &[u8], key: &VerifyingKey,
        operation: &str, cache: &Path, budget: u64) -> Result<(), PolicyError> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| denied())?.as_secs();
        self.check(manifest, bytes, key, operation, budget, now)?;
        let approved = canonical_dir(Path::new(&self.cache_dir))?;
        let actual = canonical_dir(cache)?;
        if actual != approved || actual.file_name().and_then(|s| s.to_str()) != Some("fluxbyte-cache") {
            return Err(PolicyError::Endpoint);
        }
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            if fs::metadata(&actual)?.permissions().mode() & 0o077 != 0 { return Err(PolicyError::Endpoint); }
        }
        // Reject any unrelated files, directories, links or special entries.
        // A dedicated cache must contain only regular content-addressed chunks.
        for (count, entry) in fs::read_dir(actual)?.enumerate() {
            if count >= crate::MAX_ENTRIES { return Err(PolicyError::Endpoint); }
            let entry = entry?;
            if !entry.file_type()?.is_file() || !entry.file_name().to_str().is_some_and(valid_hash) {
                return Err(PolicyError::Endpoint);
            }
        }
        registry::authorize(&self.approval_digest, &manifest.0.package, manifest.0.version,
            &self.manifest_blake3, now)?;
        // A bounded remote registry request may cross the approval expiry.
        let after = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| denied())?.as_secs();
        if after < now || after >= self.expires_unix { return Err(denied()); }
        Ok(())
    }

    /// Acquire an exclusive approved cache lease and conservatively reserve
    /// the full missing-byte budget against the signed payload-size ceiling.
    pub fn cache_session(&self, cache: &Path, budget: u64) -> Result<CacheSession, PolicyError> {
        if budget > self.max_bytes || canonical_dir(cache)? != canonical_dir(Path::new(&self.cache_dir))? {
            return Err(PolicyError::Endpoint);
        }
        let lease = CacheSession::acquire(cache)?;
        let reserve = if self.operation == "peer-serve" { 0 } else { budget };
        lease.check_quota(cache, reserve, self.max_cache_bytes)?;
        Ok(lease)
    }

    /// Recheck the exact grant during an already authorized operation.
    pub fn live_guard<'a>(&'a self, manifest: &'a VerifiedManifest) -> LiveApproval<'a> {
        LiveApproval::new(self, manifest)
    }

    fn check(&self, manifest: &VerifiedManifest, bytes: &[u8], key: &VerifyingKey,
        operation: &str, budget: u64, now: u64) -> Result<(), PolicyError> {
        if self.schema != 1 || self.distribution != "independent"
            || self.package != manifest.0.package || self.operation != operation
            || !matches!(operation, "fetch" | "peer-fetch" | "peer-serve" | "mount-linux" | "mount-windows")
            || self.expires_unix <= now || self.expires_unix - now > MAX_VALIDITY
            || self.manifest_blake3 != blake3::hash(bytes).to_hex().as_str()
            || self.publisher_key_blake3 != blake3::hash(&key.to_bytes()).to_hex().as_str()
            || key == &SigningKey::from_bytes(&[42;32]).verifying_key()
            || budget > self.max_bytes || self.origins.len() > 16 || self.peer_endpoints.len() > 16
            || (operation.starts_with("peer-") && !self.redistribution_authorized) {
            return Err(denied());
        }
        Ok(())
    }

    pub fn origin(&self, origin: &str) -> Result<(), PolicyError> {
        if self.origins.iter().any(|v| v == origin) { Ok(()) } else { Err(PolicyError::Endpoint) }
    }
    pub fn peer(&self, endpoint: &str) -> Result<(), PolicyError> {
        if self.peer_endpoints.iter().any(|v| v == endpoint) { Ok(()) } else { Err(PolicyError::Endpoint) }
    }
    /// Issue an exact pairing only after the full signed grant is authorized.
    /// Direct WAN is disabled for every existing approval without this field.
    #[allow(clippy::too_many_arguments)]
    pub fn direct_wan(&self,manifest:&VerifiedManifest,bytes:&[u8],key:&VerifyingKey,
        cache:&Path,budget:u64,server:std::net::SocketAddr,recipient:Option<std::net::IpAddr>,
        cert:&[u8],token:&[u8;32],serving:bool)->Result<DirectWanPermit,PolicyError>{
        let permit=self.direct_wan_pairing(server,recipient,cert,token,serving)?;
        self.authorize(manifest,bytes,key,if serving{"peer-serve"}else{"peer-fetch"},cache,budget)?;
        Ok(permit)
    }
    fn direct_wan_pairing(&self,server:std::net::SocketAddr,recipient:Option<std::net::IpAddr>,
        cert:&[u8],token:&[u8;32],serving:bool)->Result<DirectWanPermit,PolicyError>{
        let g=self.direct_wan.as_ref().ok_or_else(denied)?;
        let op=if serving {"peer-serve"}else{"peer-fetch"};
        if self.operation!=op || self.distribution!="independent" || !self.redistribution_authorized
            || g.server!=server || server.port()==0 || !crate::peer::direct_wan_ip(server.ip())
            || !crate::peer::direct_wan_ip(g.recipient) || g.recipient==server.ip()
            || (serving && recipient!=Some(g.recipient)) || (!serving && recipient.is_some())
            || !self.peer_endpoints.iter().any(|p|p==&server.to_string())
            || !self.peer_endpoints.iter().any(|p|p==&g.recipient.to_string())
            || g.server_cert_blake3!=blake3::hash(cert).to_hex().as_str()
            || g.token_blake3!=blake3::hash(token).to_hex().as_str()
            || token.iter().all(|&v|v==0) {
            return Err(denied());
        }
        Ok(DirectWanPermit{server,recipient:g.recipient,server_cert_blake3:g.server_cert_blake3.clone(),
            token_blake3:g.token_blake3.clone(),serving})
    }
    /// Resolve a signed, short-lived availability hint for an existing
    /// authorized direct-WAN fetch pairing. This cannot widen an approval.
    #[allow(clippy::too_many_arguments)]
    pub fn discover_peer(&self,manifest:&VerifiedManifest,bytes:&[u8],publisher:&VerifyingKey,
        cache:&Path,budget:u64,cert:&[u8],token:&[u8;32])->Result<DiscoveredPeer,PolicyError>{
        directory::discover(self,manifest,bytes,publisher,cache,budget,cert,token)
    }
    pub fn mount(&self, index: &str, target: &str, windows: bool) -> Result<(), PolicyError> {
        if self.index_hash.as_deref() != Some(index) || !valid_hash(index) {
            return Err(PolicyError::Endpoint);
        }
        let approved = self.mount_target.as_deref().ok_or(PolicyError::Endpoint)?;
        if windows {
            if !approved.eq_ignore_ascii_case(target) { return Err(PolicyError::Endpoint); }
        } else {
            let actual = canonical_dir(Path::new(target))?;
            if actual != canonical_dir(Path::new(approved))? ||
                actual.file_name().and_then(|s| s.to_str()) != Some("fluxbyte-mount") {
                return Err(PolicyError::Endpoint);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Chunk, Manifest};
    use ed25519_dalek::Signer;

    #[test]
    fn approval_is_exact_expiring_and_operation_scoped() {
        let key = SigningKey::from_bytes(&[19;32]);
        let vk = key.verifying_key();
        let bytes = serde_json::to_vec(&Manifest { schema:1, package:"indie-test".into(), version:1,
            chunks:vec![Chunk{hash:blake3::hash(b"boot").to_hex().to_string(), size:4, startup:true}] }).unwrap();
        let mut signed = b"fluxbyte-manifest-v1\0".to_vec(); signed.extend_from_slice(&bytes);
        let m = VerifiedManifest::verify(&bytes,&key.sign(&signed),&vk,"indie-test",1).unwrap();
        let mut p = Approval { approval_digest:String::new(), schema:1, distribution:"independent".into(), package:"indie-test".into(),
            manifest_blake3:blake3::hash(&bytes).to_hex().to_string(),
            publisher_key_blake3:blake3::hash(&vk.to_bytes()).to_hex().to_string(),
            expires_unix:200,operation:"fetch".into(),max_bytes:4,max_cache_bytes:8,cache_dir:"".into(),
            origins:vec!["https://example.invalid/chunks".into()],peer_endpoints:vec![],
            redistribution_authorized:false,direct_wan:None,index_hash:None,mount_target:None };
        assert!(p.check(&m,&bytes,&vk,"fetch",4,100).is_ok());
        assert!(p.check(&m,&bytes,&vk,"fetch",5,100).is_err());
        assert!(p.check(&m,&bytes,&vk,"fetch",4,200).is_err());
        assert!(p.check(&m,&bytes,&vk,"peer-fetch",4,100).is_err());
        assert!(p.check(&m,b"other",&vk,"fetch",4,100).is_err());
        assert!(p.origin("https://example.invalid/chunks").is_ok());
        assert!(p.origin("https://example.invalid/other").is_err());
        assert!(p.peer("127.0.0.1:80").is_err());
        p.operation = "peer-serve".into();
        assert!(p.check(&m,&bytes,&vk,"peer-serve",4,100).is_err());
        p.redistribution_authorized = true;
        assert!(p.check(&m,&bytes,&vk,"peer-serve",4,100).is_ok());
        let server="45.33.32.1:7443".parse().unwrap();
        let recipient="46.33.32.1".parse().unwrap();
        let token=[7;32];let cert=b"fixture";
        assert!(p.direct_wan_pairing(server,Some(recipient),cert,&token,true).is_err());
        p.peer_endpoints=vec!["45.33.32.1:7443".into(),"46.33.32.1".into()];
        p.direct_wan=Some(DirectWanGrant{server,recipient,server_cert_blake3:blake3::hash(cert).to_hex().to_string(),token_blake3:blake3::hash(&token).to_hex().to_string()});
        assert!(p.direct_wan_pairing(server,Some(recipient),cert,&token,true).is_ok());
        assert!(p.direct_wan_pairing(server,Some(recipient),b"wrong",&token,true).is_err());
        assert!(p.direct_wan_pairing(server,Some(recipient),cert,&[8;32],true).is_err());
        assert!(p.direct_wan_pairing(server,Some("46.33.32.2".parse().unwrap()),cert,&token,true).is_err());
        assert!(p.direct_wan_pairing(server,None,cert,&token,false).is_err());
        p.distribution = "steam".into();
        assert!(p.direct_wan_pairing(server,Some(recipient),cert,&token,true).is_err());
        assert!(p.check(&m,&bytes,&vk,"peer-serve",4,100).is_err());
    }
    #[test]
    fn rejects_known_platform_paths() {
        assert!(protected_component(Path::new("Steam/steamapps/fluxbyte-cache")));
        assert!(protected_component(Path::new("Epic Games/fluxbyte-cache")));
        assert!(!protected_component(Path::new("independent/fluxbyte-cache")));
    }
}
