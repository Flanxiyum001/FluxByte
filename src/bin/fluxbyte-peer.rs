//! Opt-in experimental LAN transfer CLI. Only authorized packages.
#![forbid(unsafe_code)]
use ed25519_dalek::{Signature, VerifyingKey};
use fluxbyte::delivery::{Cache, HttpsSource, Selection};
use fluxbyte::parallel::{Source, SourcePool, DEFAULT_WORKERS};
use fluxbyte::peer::{PeerServer, PeerSource, ShareToken, overlay_ip, direct_wan_ip};
use fluxbyte::discovery::{Advertiser, Lan, discover};
use fluxbyte::{VerifiedManifest, MAX_MANIFEST};
use fluxbyte::policy::Approval;
use std::fs::File;
use std::io::{self, Cursor, Read};
use std::net::TcpListener;
use std::path::Path;
use zeroize::Zeroizing;

const USAGE: &str = "fluxbyte-peer serve --authorized-content MANIFEST SIG_HEX PUBKEY_HEX PACKAGE MIN_VERSION CACHE BIND CERT_PEM KEY_PEM TOKEN_FILE UPLOAD_BYTES MAX_CONNECTIONS [--discover PREFIX | --overlay RECIPIENT_IP | --direct-wan RECIPIENT_IP]\nfluxbyte-peer discover LOCAL_IPV4 PREFIX\nfluxbyte-peer fetch startup|all MANIFEST SIG_HEX PUBKEY_HEX PACKAGE MIN_VERSION CACHE PEER_ADDR|directory SERVER_NAME TRUST_PEM TOKEN_FILE MAX_MISSING_BYTES [--overlay | --direct-wan | --directory] [--workers N] [--adaptive] [--peer ADDR SERVER_NAME TRUST_PEM TOKEN_FILE | --overlay-peer ADDR SERVER_NAME TRUST_PEM TOKEN_FILE]... [HTTPS_ORIGIN ...]";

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
fn token_bytes(path: &str) -> Result<Zeroizing<[u8;32]>, Box<dyn std::error::Error>> {
    let bytes = Zeroizing::new(read_limited(path, 32)?);
    let mut value = Zeroizing::new([0u8; 32]);
    if bytes.len() != 32 { return Err("token file must contain exactly 32 random raw bytes".into()); }
    value.copy_from_slice(&bytes);
    Ok(value)
}
fn token(path:&str)->Result<ShareToken,Box<dyn std::error::Error>>{
    Ok(ShareToken::new(*token_bytes(path)?)?)
}
fn peer_source(a: &[String], overlay: bool) -> Result<PeerSource, Box<dyn std::error::Error>> {
    let mut roots = rustls_pemfile::certs(&mut Cursor::new(read_limited(&a[2], 64 * 1024)?))
        .collect::<Result<Vec<_>, _>>()?;
    if roots.len() != 1 { return Err("exactly one independently trusted peer certificate required".into()); }
    let addr = a[0].parse()?;
    let token = token(&a[3])?;
    Ok(if overlay { PeerSource::new_overlay(addr, &a[1], roots.remove(0), token)? } else { PeerSource::new(addr, &a[1], roots.remove(0), token)? })
}
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.first().map(String::as_str) == Some("discover") {
        if a.len() != 3 { return Err(USAGE.into()); }
        let lan = Lan::new(a[1].parse()?, a[2].parse()?)?;
        let peers = discover(lan)?;
        if peers.is_empty() { println!("No candidate peers found."); }
        for peer in peers { println!("{peer} (unverified candidate; TLS credentials required)"); }
        return Ok(());
    }
    if a.len() < 13 { return Err(USAGE.into()); }
    let operation = match a[0].as_str() { "serve" => "peer-serve", "fetch" => "peer-fetch", _ => return Err(USAGE.into()) };
    let bytes = read_limited(&a[2], MAX_MANIFEST)?;
    let publisher_key = VerifyingKey::from_bytes(&decode::<32>(&a[4])?)?;
    let m = VerifiedManifest::verify(&bytes, &Signature::from_bytes(&decode::<64>(&a[3])?), &publisher_key, &a[5], a[6].parse()?)?;
    let approval = Approval::load()?;
    approval.authorize(&m, &bytes, &publisher_key, operation, Path::new(&a[7]), a[12].parse()?)?;
    let directory_mode=a[0]=="fetch"&&a[8]=="directory"&&a.get(13).map(String::as_str)==Some("--directory");
    if !directory_mode{approval.peer(&a[8])?;}
    let _lease = approval.cache_session(Path::new(&a[7]), a[12].parse()?)?;
    let cache = Cache::open(Path::new(&a[7]))?;
    if a[0] == "serve" && a[1] == "--authorized-content" && (a.len() == 14 || (a.len() == 16 && matches!(a[14].as_str(), "--discover" | "--overlay" | "--direct-wan"))) {
        let addr: std::net::SocketAddr = a[8].parse()?;
        let direct=a.get(14).map(String::as_str)==Some("--direct-wan");
        let recipient: Option<std::net::IpAddr> = if direct || a.get(14).map(String::as_str) == Some("--overlay") { approval.peer(&a[15])?; Some(a[15].parse()?) } else { None };
        let permitted = match recipient {
            Some(ip) if direct => direct_wan_ip(addr.ip()) && direct_wan_ip(ip) && ip!=addr.ip(),
            Some(ip) => overlay_ip(addr.ip()) && overlay_ip(ip) && ip != addr.ip(),
            None => matches!(addr.ip(), std::net::IpAddr::V4(v) if v.is_private() || v.is_loopback()),
        };
        if !permitted || addr.port() == 0 {
            return Err("bind address is not permitted for the selected peer mode".into());
        }
        let certs = rustls_pemfile::certs(&mut Cursor::new(read_limited(&a[9], 64 * 1024)?))
            .collect::<Result<Vec<_>, _>>()?;
        let private_pem = Zeroizing::new(read_limited(&a[10], 64 * 1024)?);
        let key = rustls_pemfile::private_key(&mut Cursor::new(private_pem.as_slice()))?
            .ok_or("missing private key")?;
        let secret=token_bytes(&a[11])?;
        let permit=if direct {
            if certs.len()!=1{return Err("direct WAN requires exactly one paired server certificate".into());}
            Some(approval.direct_wan(&m,&bytes,&publisher_key,Path::new(&a[7]),a[12].parse()?,addr,recipient,certs[0].as_ref(),&secret,true)?)
        }else{None};
        let mut server = PeerServer::new(&m, cache, certs, key, ShareToken::new(*secret)?, a[12].parse()?)?;
        let max_connections: u32 = a[13].parse()?;
        let connection_limit=if direct{256}else{100_000};
        if !(1..=connection_limit).contains(&max_connections) { return Err("invalid connection allowance".into()); }
        let listener = TcpListener::bind(addr)?;
        let advertisement = if a.get(14).map(String::as_str) == Some("--discover") {
            let std::net::IpAddr::V4(ip) = addr.ip() else { return Err("IPv4 required".into()); };
            let lan = Lan::new(ip, a[15].parse()?)?;
            Some(Advertiser::start(lan, &listener)?)
        } else { None };
        println!("Opt-in paired peer session listening on {addr}; Ctrl-C to stop.");
        if advertisement.is_some() { println!("LAN discovery enabled; endpoint hints are unauthenticated."); }
        let live=approval.live_guard(&m);
        let result = if let Some(permit)=permit.as_ref(){
            server.serve_direct_observed(listener,permit,max_connections,&||live.stopped())
        }else{match recipient {
            Some(ip) => server.serve_overlay_observed(listener, max_connections, ip,&||live.stopped()),
            None => server.serve_observed(listener, max_connections,&||live.stopped()),
        }};
        drop(advertisement);
        live.check_now()?;
        result?;
        println!("Session ended; {} payload bytes of allowance unused.", server.remaining_bytes());
    } else if a[0] == "fetch" && a.len() <= 90 {
        let selection = match a[1].as_str() {
            "startup" => Selection::Startup, "all" => Selection::All, _ => return Err(USAGE.into()),
        };
        let overlay = a.get(13).map(String::as_str) == Some("--overlay");
        let direct=a.get(13).map(String::as_str)==Some("--direct-wan");
        let mut discovered=None;
        let primary=if direct || directory_mode {
            let mut roots=rustls_pemfile::certs(&mut Cursor::new(read_limited(&a[10],64*1024)?))
                .collect::<Result<Vec<_>,_>>()?;
            if roots.len()!=1{return Err("exactly one paired certificate required".into());}
            let secret=token_bytes(&a[11])?;
            if directory_mode {
                let found=std::sync::Arc::new(approval.discover_peer(&m,&bytes,&publisher_key,Path::new(&a[7]),a[12].parse()?,roots[0].as_ref(),&secret)?);
                let source=PeerSource::new_discovered(found.clone(),&a[9],roots.remove(0),ShareToken::new(*secret)?)?;
                discovered=Some(found);
                println!("Signed directory matched the provisioned peer pairing.");
                source
            }else{
                let permit=approval.direct_wan(&m,&bytes,&publisher_key,Path::new(&a[7]),a[12].parse()?,a[8].parse()?,None,roots[0].as_ref(),&secret,false)?;
                PeerSource::new_direct(&permit,&a[9],roots.remove(0),ShareToken::new(*secret)?)?
            }
        }else{peer_source(&a[8..12],overlay)?};
        let mut sources:Vec<Source>=vec![Box::new(primary)];
        let mut workers = DEFAULT_WORKERS;
        let mut explicit_workers = false;
        let mut adaptive=false;
        let mut i = if overlay || direct || directory_mode { 14 } else { 13 };
        while i < a.len() {
            if a[i]=="--adaptive" {
                if adaptive{return Err("duplicate --adaptive".into());}
                adaptive=true;i+=1;
            } else if a[i] == "--workers" {
                if explicit_workers { return Err("duplicate --workers".into()); }
                workers = a.get(i+1).ok_or("missing worker count")?.parse()?;
                explicit_workers = true;
                i += 2;
            } else if directory_mode {
                return Err("Directory mode permits only its exact paired source; no additional endpoints".into());
            } else if matches!(a[i].as_str(), "--peer" | "--overlay-peer") {
                let args = a.get(i+1..i+5).ok_or("missing peer address/name/trust/token")?;
                if sources.len() >= 16 { return Err("too many sources".into()); }
                approval.peer(&args[0])?;
                sources.push(Box::new(peer_source(args, a[i] == "--overlay-peer")?));
                i += 5;
            } else {
                if sources.len() >= 16 { return Err("too many sources".into()); }
                approval.origin(&a[i])?;
                sources.push(Box::new(HttpsSource::new(&a[i])?));
                i += 1;
            }
        }
        let mut pool = SourcePool::new(sources, workers)?.with_operator_payload_rate()?;
        if adaptive{pool=pool.with_adaptive_window();}
        let live = approval.live_guard(&m);
        let result = pool.deliver_observed(&m, &cache, selection, a[12].parse()?, &|| discovered.as_ref().is_some_and(|d|d.stopped()) || live.stopped(), |_| {});
        live.check_now()?;
        if discovered.as_ref().is_some_and(|d|d.stopped()){return Err("Signed peer directory session expired; restart explicitly".into());}
        let result = result?;
        for (i, bytes) in result.source_bytes.iter().enumerate() { println!("Source {}: {} stored bytes", i+1, bytes); }
        let report = result.delivery;
        println!("Verified {} bytes; reused {} cached bytes; stored {} new bytes.",
            report.verified_bytes, report.cache_hit_bytes, report.stored_bytes);
    } else { return Err(USAGE.into()); }
    Ok(())
}
fn main() {
    if let Err(e) = run() { eprintln!("FluxByte peer: {e}"); std::process::exit(1); }
}
