#![forbid(unsafe_code)]
//! Experimental verified delivery primitives. No game execution.
pub mod delivery;
pub mod bandwidth;
pub mod policy;
pub mod peer;
pub mod relay;
pub mod discovery;
pub mod instant;
mod predict;
pub mod parallel;
pub mod vfs;
pub mod windows_namespace;
#[cfg(all(target_os = "windows", feature = "windows-winfsp"))]
pub mod windows_winfsp;
#[cfg(all(target_os = "linux", feature = "linux-fuse"))]
pub mod linux_fuse;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::Read;
use std::path::Path;
use thiserror::Error;

pub const MAX_CHUNK: usize = 4 * 1024 * 1024;
pub const MAX_MANIFEST: usize = 8 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 65_536;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid publisher signature")]
    Signature,
    #[error("invalid manifest: {0}")]
    Manifest(&'static str),
    #[error("invalid or corrupt chunk")]
    Chunk,
    #[error("no verified source for {0}")]
    Unavailable(String),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chunk {
    pub hash: String,
    pub size: u32,
    pub startup: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: u32,
    pub package: String,
    pub version: u64,
    pub chunks: Vec<Chunk>,
}

/// Only construct through verification using an out-of-band trusted key.
pub struct VerifiedManifest(Manifest);

impl VerifiedManifest {
    pub fn verify(
        bytes: &[u8],
        signature: &Signature,
        trusted_key: &VerifyingKey,
        expected_package: &str,
        minimum_version: u64,
    ) -> Result<Self, Error> {
        if bytes.len() > MAX_MANIFEST {
            return Err(Error::Manifest("too large"));
        }
        // Domain separation prevents reusing signatures from another protocol.
        let mut message = b"fluxbyte-manifest-v1\0".to_vec();
        message.extend_from_slice(bytes);
        trusted_key
            .verify_strict(&message, signature)
            .map_err(|_| Error::Signature)?;
        let manifest: Manifest = serde_json::from_slice(bytes)?;
        if manifest.schema != 1
            || manifest.package.is_empty()
            || manifest.package.len() > 128
            || manifest.package != expected_package
            || manifest.version < minimum_version
            || manifest.chunks.is_empty()
            || manifest.chunks.len() > MAX_ENTRIES
        {
            return Err(Error::Manifest("unsupported schema, package, version or count"));
        }
        let mut seen = HashSet::new();
        for chunk in &manifest.chunks {
            if !valid_hash(&chunk.hash)
                || chunk.size == 0
                || chunk.size as usize > MAX_CHUNK
                || !seen.insert(&chunk.hash)
            {
                return Err(Error::Manifest("invalid or duplicate chunk"));
            }
        }
        Ok(Self(manifest))
    }

    /// Startup chunks first, with stable ordering within each priority.
    pub fn plan(&self) -> Vec<&Chunk> {
        let mut chunks: Vec<_> = self.0.chunks.iter().collect();
        chunks.sort_by_key(|chunk| !chunk.startup);
        chunks
    }

    pub fn startup_bytes(&self) -> u64 {
        self.0.chunks.iter().filter(|c| c.startup).map(|c| u64::from(c.size)).sum()
    }

    pub fn total_bytes(&self) -> u64 {
        self.0.chunks.iter().map(|c| u64::from(c.size)).sum()
    }
}

fn valid_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn verify_chunk(chunk: &Chunk, bytes: &[u8]) -> Result<(), Error> {
    if !valid_hash(&chunk.hash)
        || chunk.size == 0
        || chunk.size as usize > MAX_CHUNK
        || bytes.len() != chunk.size as usize
        || blake3::hash(bytes).to_hex().as_str() != chunk.hash.as_str()
    {
        return Err(Error::Chunk);
    }
    Ok(())
}

/// Local-only source simulation. All directories must be explicitly selected,
/// private to the operator, and not writable by untrusted local processes.
/// The same verification is required of every source, including cache hits.
/// No file is executed or written by this function.
pub fn read_from_sources(chunk: &Chunk, sources: &[&Path]) -> Result<Vec<u8>, Error> {
    if !valid_hash(&chunk.hash) || chunk.size == 0 || chunk.size as usize > MAX_CHUNK {
        return Err(Error::Chunk);
    }
    for source in sources {
        let path = source.join(&chunk.hash);
        let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
        if !meta.is_file() || meta.len() != u64::from(chunk.size) {
            continue;
        }
        let Ok(file) = std::fs::File::open(path) else { continue };
        let mut bytes = Vec::with_capacity(chunk.size as usize);
        if file.take(u64::from(chunk.size) + 1).read_to_end(&mut bytes).is_ok()
            && verify_chunk(chunk, &bytes).is_ok()
        {
            return Ok(bytes);
        }
    }
    Err(Error::Unavailable(chunk.hash.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn chunk(bytes: &[u8], startup: bool) -> Chunk {
        Chunk { hash: blake3::hash(bytes).to_hex().to_string(), size: bytes.len() as u32, startup }
    }

    fn signed(chunks: Vec<Chunk>) -> (Vec<u8>, Signature, VerifyingKey) {
        // Fixed key ONLY for tests. Never use it for releases.
        let key = SigningKey::from_bytes(&[42; 32]);
        let bytes = serde_json::to_vec(&Manifest {
            schema: 1, package: "synthetic".into(), version: 2, chunks,
        }).unwrap();
        let mut msg = b"fluxbyte-manifest-v1\0".to_vec();
        msg.extend_from_slice(&bytes);
        (bytes, key.sign(&msg), key.verifying_key())
    }

    #[test]
    fn signed_manifest_prioritizes_startup() {
        let (b, s, k) = signed(vec![chunk(b"later", false), chunk(b"boot", true)]);
        let m = VerifiedManifest::verify(&b, &s, &k, "synthetic", 2).unwrap();
        assert!(m.plan()[0].startup);
        assert_eq!(m.startup_bytes(), 4);
        assert_eq!(m.total_bytes(), 9);
    }

    #[test]
    fn rejects_modified_manifest_and_wrong_key() {
        let (mut b, s, k) = signed(vec![chunk(b"boot", true)]);
        let other = SigningKey::from_bytes(&[7; 32]).verifying_key();
        assert!(VerifiedManifest::verify(&b, &s, &other, "synthetic", 1).is_err());
        b.push(b' ');
        assert!(VerifiedManifest::verify(&b, &s, &k, "synthetic", 1).is_err());
    }

    #[test]
    fn rejects_wrong_package_and_rollback() {
        let (b, s, k) = signed(vec![chunk(b"boot", true)]);
        assert!(VerifiedManifest::verify(&b, &s, &k, "other", 1).is_err());
        assert!(VerifiedManifest::verify(&b, &s, &k, "synthetic", 3).is_err());
    }

    #[test]
    fn rejects_bad_hash_duplicate_and_oversized_chunk() {
        let mut bad = chunk(b"boot", true);
        bad.hash = "../secret".into();
        let mut large = chunk(b"boot", true);
        large.size = MAX_CHUNK as u32 + 1;
        let c = chunk(b"boot", true);
        for chunks in [vec![bad], vec![large], vec![c.clone(), c]] {
            let (b, s, k) = signed(chunks);
            assert!(VerifiedManifest::verify(&b, &s, &k, "synthetic", 1).is_err());
        }
    }

    #[test]
    fn rejects_corrupt_or_truncated_bytes() {
        let c = chunk(b"boot", true);
        assert!(verify_chunk(&c, b"boot").is_ok());
        assert!(verify_chunk(&c, b"boox").is_err());
        assert!(verify_chunk(&c, b"boo").is_err());
    }

    #[test]
    fn fallback_skips_corrupt_source() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let a = root.join("a");
        let b = root.join("b");
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        let c = chunk(b"boot", true);
        std::fs::write(a.join(&c.hash), b"boox").unwrap();
        std::fs::write(b.join(&c.hash), b"boot").unwrap();
        let result = read_from_sources(&c, &[&a, &b]);
        let fail = read_from_sources(&c, &[&a]);
        assert_eq!(result.unwrap(), b"boot");
        assert!(fail.is_err());
    }
}
