//! Minimal explicit CLI for publisher-authorized chunk retrieval.
#![forbid(unsafe_code)]
use ed25519_dalek::{Signature, VerifyingKey};
use fluxbyte::delivery::{deliver, Cache, ChunkSource, HttpsSource, Selection};
use fluxbyte::{VerifiedManifest, MAX_MANIFEST};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

fn decode<const N: usize>(s: &str) -> Result<[u8; N], io::Error> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid hex key or signature");
    if s.len() != N * 2 || !s.is_ascii() { return Err(invalid()); }
    let mut bytes = [0; N];
    for (i, out) in bytes.iter_mut().enumerate() {
        *out = u8::from_str_radix(&s[2*i..2*i+2], 16).map_err(|_| invalid())?;
    }
    Ok(bytes)
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 8 || args.len() > 24 {
        return Err("usage: fluxbyte <startup|all> <manifest.json> <signature-hex> <trusted-public-key-hex> <expected-package> <min-version> <private-existing-cache-dir> <max-missing-bytes> [https-origin ...]".into());
    }
    let selection = match args[0].as_str() {
        "startup" => Selection::Startup,
        "all" => Selection::All,
        _ => return Err("selection must be startup or all".into()),
    };
    let mut bytes = Vec::new();
    File::open(&args[1])?.take(MAX_MANIFEST as u64 + 1).read_to_end(&mut bytes)?;
    let signature = Signature::from_bytes(&decode::<64>(&args[2])?);
    let key = VerifyingKey::from_bytes(&decode::<32>(&args[3])?)?;
    let manifest = VerifiedManifest::verify(&bytes, &signature, &key, &args[4], args[5].parse()?)?;
    let cache = Cache::open(Path::new(&args[6]))?;
    let budget = args[7].parse()?;
    let origins = args[8..].iter().map(|s| HttpsSource::new(s)).collect::<Result<Vec<_>, _>>()?;
    let sources: Vec<&dyn ChunkSource> = origins.iter().map(|s| s as &dyn ChunkSource).collect();
    let report = deliver(&manifest, &cache, &sources, selection, budget)?;
    println!("Verified {} chunks, {} bytes; cache hits {} bytes; newly stored {} bytes.",
        report.verified_chunks, report.verified_bytes, report.cache_hit_bytes, report.stored_bytes);
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("FluxByte: {e}");
        std::process::exit(1);
    }
}
