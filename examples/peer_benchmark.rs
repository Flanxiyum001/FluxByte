//! Reproducible real TCP/TLS loopback benchmark with authorized synthetic data.
//! Not a WAN, physical disk or commercial-game performance claim.
use ed25519_dalek::{Signer, SigningKey};
use fluxbyte::{Chunk, Manifest, VerifiedManifest};
use fluxbyte::delivery::{Cache, deliver, Selection};
use fluxbyte::peer::{PeerServer, PeerSource, ShareToken};
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::{net::TcpListener, time::Instant};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let source_dir = tempfile::tempdir()?;
    let target_dir = tempfile::tempdir()?;
    let mut chunks = Vec::new();
    for i in 0..8u8 {
        let bytes = vec![i; 1024 * 1024];
        let hash = blake3::hash(&bytes).to_hex().to_string();
        std::fs::write(source_dir.path().join(&hash), &bytes)?;
        chunks.push(Chunk { hash, size: bytes.len() as u32, startup: i == 0 });
    }
    let bytes = serde_json::to_vec(&Manifest { schema: 1, package: "loopback-benchmark".into(), version: 1, chunks })?;
    let key = SigningKey::from_bytes(&[42;32]); // synthetic fixture only
    let mut msg = b"fluxbyte-manifest-v1\0".to_vec();
    msg.extend_from_slice(&bytes);
    let manifest = VerifiedManifest::verify(&bytes, &key.sign(&msg), &key.verifying_key(), "loopback-benchmark", 1)?;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let root = cert.cert.der().clone();
    let private = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into();
    let mut token = [0;32];
    getrandom::fill(&mut token).map_err(|_| std::io::Error::other("randomness unavailable"))?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let peer = PeerSource::new(listener.local_addr()?, "localhost", root.clone(), ShareToken::new(token)?)?;
    let mut server = PeerServer::new(&manifest, Cache::open(source_dir.path())?, vec![root], private, ShareToken::new(token)?, manifest.total_bytes())?;
    let thread = std::thread::spawn(move || server.serve(listener, 8));
    let cache = Cache::open(target_dir.path())?;
    let started = Instant::now();
    let startup = deliver(&manifest, &cache, &[&peer], Selection::Startup, manifest.total_bytes())?;
    let startup_ms = started.elapsed().as_secs_f64() * 1000.0;
    let remaining = deliver(&manifest, &cache, &[&peer], Selection::All, manifest.total_bytes()-startup.stored_bytes)?;
    let complete_ms = started.elapsed().as_secs_f64() * 1000.0;
    thread.join().map_err(|_| std::io::Error::other("peer worker panicked"))??;
    let warm = Instant::now();
    let cached = deliver(&manifest, &cache, &[], Selection::All, 0)?;
    let warm_ms = warm.elapsed().as_secs_f64()*1000.0;
    assert_eq!(startup.stored_bytes, 1024*1024);
    assert_eq!(startup.stored_bytes + remaining.stored_bytes, manifest.total_bytes());
    assert_eq!(cached.cache_hit_bytes, manifest.total_bytes());
    println!("{}", serde_json::json!({"scenario":"synthetic TLS loopback","payload_bytes":manifest.total_bytes(),"startup_bytes":startup.stored_bytes,"startup_ms":startup_ms,"complete_ms":complete_ms,"warm_verify_ms":warm_ms}));
    Ok(())
}
