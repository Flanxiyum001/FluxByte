//! Opt-in experimental LAN transfer CLI. Only authorized packages.
#![forbid(unsafe_code)]
use ed25519_dalek::{Signature, VerifyingKey};
use fluxbyte::delivery::{deliver, Cache, ChunkSource, HttpsSource, Selection};
use fluxbyte::peer::{PeerServer, PeerSource, ShareToken};
use fluxbyte::{VerifiedManifest, MAX_MANIFEST};
use std::fs::File;
use std::io::{self, Cursor, Read};
use std::net::TcpListener;
use std::path::Path;
use zeroize::Zeroizing;

const USAGE: &str = "fluxbyte-peer serve --authorized-content MANIFEST SIG_HEX PUBKEY_HEX PACKAGE MIN_VERSION CACHE BIND CERT_PEM KEY_PEM TOKEN_FILE UPLOAD_BYTES MAX_CONNECTIONS\nfluxbyte-peer fetch startup|all MANIFEST SIG_HEX PUBKEY_HEX PACKAGE MIN_VERSION CACHE PEER_ADDR SERVER_NAME TRUST_PEM TOKEN_FILE MAX_MISSING_BYTES [HTTPS_ORIGIN ...]";

fn decode<const N: usize>(s: &str) -> Result<[u8; N], io::Error> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid hex");
    if s.len() != N * 2 || !s.is_ascii() { return Err(invalid()); }
    let mut bytes = [0; N];
    for (i, out) in bytes.iter_mut().enumerate() {
        *out = u8::from_str_radix(&s[2*i..2*i+2], 16).map_err(|_| invalid())?;
    }
    Ok(bytes)
}
fn read_limited(path: &str, max: usize) -> Result<Vec<u8>, io::Error> {
    let mut bytes = Vec::new();
    File::open(path)?.take(max as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max { return Err(io::Error::new(io::ErrorKind::InvalidData, "file too large")); }
    Ok(bytes)
}
fn token(path: &str) -> Result<ShareToken, Box<dyn std::error::Error>> {
    let bytes = Zeroizing::new(read_limited(path, 32)?);
    let mut value = Zeroizing::new([0u8; 32]);
    if bytes.len() != 32 { return Err("token file must contain exactly 32 random raw bytes".into()); }
    value.copy_from_slice(&bytes);
    Ok(ShareToken::new(*value)?)
}
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() < 13 { return Err(USAGE.into()); }
    let m = VerifiedManifest::verify(&read_limited(&a[2], MAX_MANIFEST)?,
        &Signature::from_bytes(&decode::<64>(&a[3])?),
        &VerifyingKey::from_bytes(&decode::<32>(&a[4])?)?, &a[5], a[6].parse()?)?;
    let cache = Cache::open(Path::new(&a[7]))?;
    if a[0] == "serve" && a[1] == "--authorized-content" && a.len() == 14 {
        let addr: std::net::SocketAddr = a[8].parse()?;
        // Check before binding, even briefly.
        if !matches!(addr.ip(), std::net::IpAddr::V4(v) if v.is_private() || v.is_loopback()) || addr.port() == 0 {
            return Err("bind to an explicit private IPv4 or loopback address".into());
        }
        let certs = rustls_pemfile::certs(&mut Cursor::new(read_limited(&a[9], 64 * 1024)?))
            .collect::<Result<Vec<_>, _>>()?;
        let private_pem = Zeroizing::new(read_limited(&a[10], 64 * 1024)?);
        let key = rustls_pemfile::private_key(&mut Cursor::new(private_pem.as_slice()))?
            .ok_or("missing private key")?;
        let mut server = PeerServer::new(&m, cache, certs, key, token(&a[11])?, a[12].parse()?)?;
        let listener = TcpListener::bind(addr)?;
        println!("Opt-in private peer session listening on {addr}; Ctrl-C to stop.");
        server.serve(listener, a[13].parse()?)?;
        println!("Session ended; {} payload bytes of allowance unused.", server.remaining_bytes());
    } else if a[0] == "fetch" && a.len() <= 28 {
        let selection = match a[1].as_str() {
            "startup" => Selection::Startup, "all" => Selection::All, _ => return Err(USAGE.into()),
        };
        let mut roots = rustls_pemfile::certs(&mut Cursor::new(read_limited(&a[10], 64 * 1024)?))
            .collect::<Result<Vec<_>, _>>()?;
        if roots.len() != 1 { return Err("exactly one independently trusted peer certificate required".into()); }
        let peer = PeerSource::new(a[8].parse()?, &a[9], roots.remove(0), token(&a[11])?)?;
        let origins = a[13..].iter().map(|s| HttpsSource::new(s)).collect::<Result<Vec<_>, _>>()?;
        let mut sources: Vec<&dyn ChunkSource> = vec![&peer];
        sources.extend(origins.iter().map(|o| o as &dyn ChunkSource));
        let report = deliver(&m, &cache, &sources, selection, a[12].parse()?)?;
        println!("Verified {} bytes; reused {} cached bytes; stored {} new bytes.",
            report.verified_bytes, report.cache_hit_bytes, report.stored_bytes);
    } else { return Err(USAGE.into()); }
    Ok(())
}
fn main() {
    if let Err(e) = run() { eprintln!("FluxByte peer: {e}"); std::process::exit(1); }
}
