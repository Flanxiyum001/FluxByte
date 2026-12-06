//! Bounded HTTPS delivery and persistent, verified chunk cache.
//! The operator must supply trusted metadata, approved origins and a private cache.
use crate::{valid_hash, verify_chunk, Chunk, Error, VerifiedManifest, MAX_CHUNK};
use crate::bandwidth::{PayloadRate,PacedReader};
use reqwest::blocking::Client;
use reqwest::{redirect::Policy, Url};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error as ThisError;

pub(crate) const MAX_SOURCES: usize = 16;
pub(crate) const ATTEMPTS_PER_SOURCE: usize = 2;

#[derive(Debug, ThisError)]
pub enum DeliveryError {
    #[error(transparent)]
    Core(#[from] Error),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("invalid HTTPS origin")]
    Origin,
    #[error("HTTPS request failed")]
    Http,
    #[error("unexpected HTTP status, encoding or length")]
    Response,
    #[error("cache path is not a regular file or private directory")]
    CachePath,
    #[error("missing-byte budget exceeded")]
    Budget,
    #[error("peer transfer failed or was denied")]
    Peer,
    #[error("no usable source for chunk {0}")]
    Unavailable(String),
    #[error("worker count must be between 1 and 8")]
    WorkerCount,
    #[error("transfer worker failed")]
    WorkerFailed,
    #[error("too many sources")]
    SourceCount,
    #[error("manifest has no startup chunks")]
    EmptyStartup,
    #[error("transfer cancelled")]
    Cancelled,
    #[error("download rate must be between 256 and 1048576 KiB/s")]
    RateLimit,
    #[error("source does not support payload pacing")]
    RateUnsupported,
}

fn check_descriptor(chunk: &Chunk) -> Result<(), DeliveryError> {
    if !valid_hash(&chunk.hash) || chunk.size == 0 || chunk.size as usize > MAX_CHUNK {
        return Err(Error::Chunk.into());
    }
    Ok(())
}

fn bounded_read(reader: impl Read, chunk: &Chunk) -> Result<Vec<u8>, DeliveryError> {
    check_descriptor(chunk)?;
    let mut data = Vec::with_capacity(chunk.size as usize);
    reader.take(u64::from(chunk.size) + 1).read_to_end(&mut data)?;
    verify_chunk(chunk, &data)?;
    Ok(data)
}

/// Implementations must be trusted code, not dynamically loaded peer plugins.
/// Each implementation must bound its own I/O and allocation.
pub trait ChunkSource {
    fn fetch(&self, chunk: &Chunk) -> Result<Vec<u8>, DeliveryError>;
    /// Sources must explicitly implement pacing; never silently fall back.
    fn fetch_paced(&self,_chunk:&Chunk,_rate:&PayloadRate,_stop:&dyn Fn()->bool)->Result<Vec<u8>,DeliveryError>{
        Err(DeliveryError::RateUnsupported)
    }
}

/// Origins are configured by the operator, never supplied by peers or manifests.
/// No redirects, implicit proxy configuration, credentials or insecure TLS options.
pub struct HttpsSource {
    base: Url,
    client: Client,
}

// Defense in depth for well-known platform infrastructure. This is not
// an exhaustive domain inventory or proof of authorization for other hosts.
pub(crate) fn platform_host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    ["steampowered.com", "steamcontent.com", "steamstatic.com", "steamcommunity.com",
     "valvesoftware.com", "epicgames.com", "epicgames.dev", "unrealengine.com",
     "ea.com", "origin.com", "ubisoft.com", "ubi.com", "ubisoftconnect.com",
     "battle.net", "blizzard.com", "riotgames.com", "riotcdn.net", "playvalorant.com",
     "gog.com", "gog-statics.com", "rockstargames.com", "xbox.com", "xboxlive.com",
     "playstation.com", "easy.ac", "battleye.com"].iter().any(|d|
        host == *d || host.strip_suffix(*d).is_some_and(|prefix| prefix.ends_with('.')))
}

impl HttpsSource {
    pub fn new(origin: &str) -> Result<Self, DeliveryError> {
        let base = Url::parse(origin).map_err(|_| DeliveryError::Origin)?;
        if base.scheme() != "https"
            || base.host_str().is_none()
            || base.host_str().is_some_and(platform_host)
            || base.cannot_be_a_base()
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(DeliveryError::Origin);
        }
        let client = Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|_| DeliveryError::Http)?;
        Ok(Self { base, client })
    }

    fn chunk_url(&self, chunk: &Chunk) -> Result<Url, DeliveryError> {
        check_descriptor(chunk)?;
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| DeliveryError::Origin)?
            .pop_if_empty()
            .push(&chunk.hash);
        Ok(url)
    }
}

impl HttpsSource {
    fn response(&self,chunk:&Chunk)->Result<reqwest::blocking::Response,DeliveryError>{
        let response = self.client.get(self.chunk_url(chunk)?)
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .send().map_err(|_| DeliveryError::Http)?;
        if response.status() != reqwest::StatusCode::OK
            || response.headers().get_all(reqwest::header::CONTENT_ENCODING)
                .iter().any(|v| v.as_bytes() != b"identity")
            || response.content_length().is_some_and(|n| n != u64::from(chunk.size))
        {
            return Err(DeliveryError::Response);
        }
        Ok(response)
    }
}
impl ChunkSource for HttpsSource {
    fn fetch(&self,chunk:&Chunk)->Result<Vec<u8>,DeliveryError>{bounded_read(self.response(chunk)?,chunk)}
    fn fetch_paced(&self,chunk:&Chunk,rate:&PayloadRate,stop:&dyn Fn()->bool)->Result<Vec<u8>,DeliveryError>{
        if stop(){return Err(DeliveryError::Cancelled);}
        bounded_read(PacedReader::new(self.response(chunk)?,rate,stop),chunk)
    }
}

/// An existing, operator-controlled directory. It must be private, with no
/// untrusted local writers. Local filesystem races and eviction are out of scope.
pub struct Cache {
    root: PathBuf,
}

impl Cache {
    pub fn open(root: &Path) -> Result<Self, DeliveryError> {
        if !fs::symlink_metadata(root)?.is_dir() {
            return Err(DeliveryError::CachePath);
        }
        Ok(Self { root: root.canonicalize()? })
    }

    #[cfg(all(target_os = "linux", feature = "linux-fuse"))]
    pub(crate) fn root(&self) -> &Path { &self.root }

    fn path(&self, chunk: &Chunk) -> Result<PathBuf, DeliveryError> {
        check_descriptor(chunk)?;
        Ok(self.root.join(&chunk.hash))
    }

    /// Revalidate every read. Corrupt regular entries are cache misses;
    /// links and other non-regular entries fail closed.
    pub fn read(&self, chunk: &Chunk) -> Result<Option<Vec<u8>>, DeliveryError> {
        let path = self.path(chunk)?;
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if !meta.is_file() {
            return Err(DeliveryError::CachePath);
        }
        if meta.len() != u64::from(chunk.size) {
            return Ok(None);
        }
        match bounded_read(File::open(path)?, chunk) {
            Ok(data) => Ok(Some(data)),
            Err(DeliveryError::Core(Error::Chunk)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub(crate) fn store(&self, chunk: &Chunk, data: &[u8]) -> Result<(), DeliveryError> {
        let path = self.path(chunk)?;
        verify_chunk(chunk, data)?;
        // Never replace symlinks or special entries. Private-directory assumption
        // is required to prevent races between this check and the atomic rename.
        match fs::symlink_metadata(&path) {
            Ok(m) if !m.is_file() => return Err(DeliveryError::CachePath),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let mut tmp = tempfile::NamedTempFile::new_in(&self.root)?;
        tmp.write_all(data)?;
        tmp.as_file().sync_all()?;
        tmp.persist(path).map_err(|e| e.error)?;
        // Directory durability is not guaranteed across power loss. A missing
        // or corrupt entry will be fetched and verified again on the next run.
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    Startup,
    All,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub verified_bytes: u64,
    pub cache_hit_bytes: u64,
    /// Successfully fetched and stored payload, not wire traffic or retries.
    pub stored_bytes: u64,
    pub verified_chunks: usize,
}

/// Retrieve a verified startup subset or complete chunk inventory.
/// Budget limits successfully stored missing bytes, not retry/wire traffic.
/// Completed chunks remain cached if a later chunk fails. No application is
/// launched; only verified chunk availability is established.
pub fn deliver(
    manifest: &VerifiedManifest,
    cache: &Cache,
    sources: &[&dyn ChunkSource],
    selection: Selection,
    max_missing_bytes: u64,
) -> Result<Report, DeliveryError> {
    if sources.len() > MAX_SOURCES {
        return Err(DeliveryError::SourceCount);
    }
    if selection == Selection::Startup && manifest.startup_bytes() == 0 {
        return Err(DeliveryError::EmptyStartup);
    }
    let mut report = Report::default();
    for chunk in manifest.plan() {
        if selection == Selection::Startup && !chunk.startup {
            break;
        }
        let size = u64::from(chunk.size);
        if cache.read(chunk)?.is_some() {
            report.cache_hit_bytes += size;
        } else {
            if size > max_missing_bytes.saturating_sub(report.stored_bytes) {
                return Err(DeliveryError::Budget);
            }
            let mut verified = None;
            'sources: for source in sources {
                for _ in 0..ATTEMPTS_PER_SOURCE {
                    if let Ok(data) = source.fetch(chunk) {
                        if verify_chunk(chunk, &data).is_ok() {
                            verified = Some(data);
                            break 'sources;
                        }
                    }
                }
            }
            let data = verified.ok_or_else(|| DeliveryError::Unavailable(chunk.hash.clone()))?;
            cache.store(chunk, &data)?;
            report.stored_bytes += size;
        }
        report.verified_bytes += size;
        report.verified_chunks += 1;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Manifest;
    use ed25519_dalek::{Signer, SigningKey};
    use std::cell::Cell;

    fn chunk(data: &[u8], startup: bool) -> Chunk {
        Chunk { hash: blake3::hash(data).to_hex().to_string(), size: data.len() as u32, startup }
    }

    fn manifest() -> VerifiedManifest {
        let key = SigningKey::from_bytes(&[42; 32]); // public fixture only
        let bytes = serde_json::to_vec(&Manifest {
            schema: 1, package: "fixture".into(), version: 1,
            chunks: vec![chunk(b"later", false), chunk(b"boot", true)],
        }).unwrap();
        let mut msg = b"fluxbyte-manifest-v1\0".to_vec();
        msg.extend_from_slice(&bytes);
        VerifiedManifest::verify(&bytes, &key.sign(&msg), &key.verifying_key(), "fixture", 1).unwrap()
    }

    struct Mock { calls: Cell<usize>, corrupt: bool }
    impl ChunkSource for Mock {
        fn fetch(&self, c: &Chunk) -> Result<Vec<u8>, DeliveryError> {
            self.calls.set(self.calls.get() + 1);
            if self.corrupt { return Ok(vec![0; c.size as usize]); }
            for data in [b"boot".as_slice(), b"later".as_slice()] {
                if verify_chunk(c, data).is_ok() { return Ok(data.to_vec()); }
            }
            Err(DeliveryError::Response)
        }
    }

    #[test]
    fn startup_then_resume_and_offline_cache_hit() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(temp.path()).unwrap();
        let m = manifest();
        let source = Mock { calls: Cell::new(0), corrupt: false };
        let first = deliver(&m, &cache, &[&source], Selection::Startup, 4).unwrap();
        assert_eq!(first.stored_bytes, 4);
        assert_eq!(source.calls.get(), 1);
        assert!(cache.read(&chunk(b"later", false)).unwrap().is_none());
        drop(cache);
        let cache = Cache::open(temp.path()).unwrap();
        let all = deliver(&m, &cache, &[&source], Selection::All, 5).unwrap();
        assert_eq!((all.cache_hit_bytes, all.stored_bytes), (4, 5));
        assert_eq!(source.calls.get(), 2);
        assert_eq!(deliver(&m, &cache, &[], Selection::All, 0).unwrap().cache_hit_bytes, 9);
    }

    #[test]
    fn malicious_source_fallback_and_bounded_attempts() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(temp.path()).unwrap();
        let bad = Mock { calls: Cell::new(0), corrupt: true };
        let good = Mock { calls: Cell::new(0), corrupt: false };
        let m = manifest();
        assert!(deliver(&m, &cache, &[&bad], Selection::Startup, 4).is_err());
        assert_eq!(bad.calls.get(), ATTEMPTS_PER_SOURCE);
        assert!(cache.read(&chunk(b"boot", true)).unwrap().is_none());
        deliver(&m, &cache, &[&bad, &good], Selection::Startup, 4).unwrap();
        assert_eq!(good.calls.get(), 1);
    }

    #[test]
    fn budget_preserves_completed_chunks() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(temp.path()).unwrap();
        let source = Mock { calls: Cell::new(0), corrupt: false };
        let m = manifest();
        assert!(matches!(deliver(&m, &cache, &[&source], Selection::All, 4), Err(DeliveryError::Budget)));
        assert_eq!(source.calls.get(), 1);
        assert_eq!(cache.read(&chunk(b"boot", true)).unwrap().unwrap(), b"boot");
    }

    #[test]
    fn corrupt_cache_is_repaired_not_trusted() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(temp.path()).unwrap();
        let c = chunk(b"boot", true);
        fs::write(temp.path().join(&c.hash), b"boox").unwrap();
        assert!(cache.read(&c).unwrap().is_none());
        let source = Mock { calls: Cell::new(0), corrupt: false };
        deliver(&manifest(), &cache, &[&source], Selection::Startup, 4).unwrap();
        assert_eq!(cache.read(&c).unwrap().unwrap(), b"boot");
    }

    #[test]
    fn rejects_nonregular_cache_entry() {
        let temp = tempfile::tempdir().unwrap();
        let cache = Cache::open(temp.path()).unwrap();
        let c = chunk(b"boot", true);
        fs::create_dir(temp.path().join(&c.hash)).unwrap();
        assert!(matches!(cache.read(&c), Err(DeliveryError::CachePath)));
    }

    #[test]
    fn paced_bounded_reader_still_rejects_corruption_and_oversize(){
        let c=chunk(b"boot",true);let rate=PayloadRate::new(256).unwrap();
        assert_eq!(bounded_read(PacedReader::new(b"boot".as_slice(),&rate,&||false),&c).unwrap(),b"boot");
        assert!(bounded_read(PacedReader::new(b"boox".as_slice(),&rate,&||false),&c).is_err());
        assert!(bounded_read(PacedReader::new(b"bootextra".as_slice(),&rate,&||false),&c).is_err());
    }
    #[test]
    fn bounded_reads_reject_oversize_truncation_and_corruption() {
        let c = chunk(b"boot", true);
        for data in [b"bootextra".as_slice(), b"boo".as_slice(), b"boox".as_slice()] {
            assert!(bounded_read(data, &c).is_err());
        }
        assert_eq!(bounded_read(b"boot".as_slice(), &c).unwrap(), b"boot");
    }

    #[test]
    fn origin_policy_and_chunk_url() {
        for origin in ["http://example.com", "file:///tmp", "https://u:p@example.com", "https://example.com/?x=1", "https://example.com/#x"] {
            assert!(HttpsSource::new(origin).is_err());
        }
        for origin in ["https://cdn.steamcontent.com/chunks/", "https://epicgames.com./", "https://download.riotcdn.net/", "https://battle.net/"] {
            assert!(HttpsSource::new(origin).is_err());
        }
        assert!(!platform_host("notsteamcontent.com"));
        let source = HttpsSource::new("https://example.com/chunks/").unwrap();
        let c = chunk(b"boot", true);
        assert_eq!(source.chunk_url(&c).unwrap().as_str(), format!("https://example.com/chunks/{}", c.hash));
        let mut bad = c;
        bad.hash = "../secret".into();
        assert!(source.chunk_url(&bad).is_err());
    }
}
