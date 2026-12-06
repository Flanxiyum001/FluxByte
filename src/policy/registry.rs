//! Signed independent-content authorization registry and local rollback ledger.
//! The independently provisioned authority is not a store or anti-cheat provider.
use super::{canonical_dir, denied, protected_component, PolicyError};
use crate::{valid_hash, delivery::platform_host};
use reqwest::{blocking::Client, redirect::Policy, Url};
use std::time::{Duration,SystemTime,UNIX_EPOCH};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io::{Read, Write}, path::{Path, PathBuf}};

const MAX_FILE: u64 = 2 * 1024 * 1024;
const MAX_GRANTS: usize = 4096;
const MAX_ENVELOPE: u64 = 4 * MAX_FILE;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    registry: String,
    signature: String,
}
fn decode_envelope(bytes:&[u8])->Result<(Vec<u8>,Signature),PolicyError> {
    if bytes.len() as u64>MAX_ENVELOPE {return Err(PolicyError::Registry);}
    let e:Envelope=serde_json::from_slice(bytes).map_err(|_|PolicyError::Registry)?;
    if e.registry.len() as u64>MAX_FILE {return Err(PolicyError::Registry);}
    let sig=Signature::from_bytes(&hex::<64>(&e.signature)?);
    Ok((e.registry.into_bytes(),sig))
}
pub(super) fn endpoint(value:&str)->Result<Url,PolicyError> {
    let url=Url::parse(value).map_err(|_|PolicyError::Registry)?;
    if url.scheme()!="https" || url.host_str().is_none() || url.host_str().is_some_and(platform_host)
        || url.cannot_be_a_base() || !url.username().is_empty() || url.password().is_some()
        || url.query().is_some() || url.fragment().is_some() {
        return Err(PolicyError::Registry);
    }
    Ok(url)
}
fn client_builder()->reqwest::blocking::ClientBuilder {
    Client::builder().use_rustls_tls().https_only(true).redirect(Policy::none()).no_proxy()
        .connect_timeout(Duration::from_secs(3)).timeout(Duration::from_secs(5))
}
pub(super) fn fetch(url:Url)->Result<Vec<u8>,PolicyError> {
    let client=client_builder().build().map_err(|_|PolicyError::Registry)?;
    fetch_with_client(&client,url)
}
pub(super) fn fetch_bounded(url:Url,max:u64)->Result<Vec<u8>,PolicyError>{
    if max==0||max>MAX_ENVELOPE{return Err(PolicyError::Registry);}
    let client=client_builder().build().map_err(|_|PolicyError::Registry)?;
    fetch_with_limit(&client,url,max)
}
/// Directory-specific client authentication. The credential is sent only
/// to the explicitly provisioned HTTPS authority, with dedicated trust.
pub(super) fn fetch_directory(url:Url,max:u64)->Result<Vec<u8>,PolicyError>{
    let identity=std::env::var_os("FLUXBYTE_PEER_DIRECTORY_IDENTITY");
    let trust=std::env::var_os("FLUXBYTE_PEER_DIRECTORY_TRUST");
    match (identity,trust){
        (None,None)=>fetch_bounded(url,max),
        (Some(identity),Some(trust))=>{
            let identity=Path::new(&identity);
            #[cfg(unix)]{
                use std::os::unix::fs::PermissionsExt;
                if fs::metadata(identity)?.permissions().mode()&0o077!=0{return Err(PolicyError::Registry);}
            }
            let pem=zeroize::Zeroizing::new(read(identity,64*1024)?);
            let roots=rustls_pemfile::certs(&mut std::io::Cursor::new(read(Path::new(&trust),64*1024)?))
                .collect::<Result<Vec<_>,_>>()?;
            if roots.len()!=1{return Err(PolicyError::Registry);}
            let root=reqwest::Certificate::from_der(roots[0].as_ref()).map_err(|_|PolicyError::Registry)?;
            let identity=reqwest::Identity::from_pem(pem.as_slice()).map_err(|_|PolicyError::Registry)?;
            let client=client_builder().http1_only().min_tls_version(reqwest::tls::Version::TLS_1_3)
                .tls_built_in_root_certs(false).add_root_certificate(root).identity(identity)
                .build().map_err(|_|PolicyError::Registry)?;
            if max==0||max>MAX_ENVELOPE{return Err(PolicyError::Registry);}
            fetch_with_limit(&client,url,max)
        }
        _=>Err(PolicyError::Registry),
    }
}
fn fetch_with_client(client:&Client,url:Url)->Result<Vec<u8>,PolicyError> {
    fetch_with_limit(client,url,MAX_ENVELOPE)
}
fn fetch_with_limit(client:&Client,url:Url,max:u64)->Result<Vec<u8>,PolicyError>{
    let response=client.get(url).header(reqwest::header::ACCEPT_ENCODING,"identity")
        .header(reqwest::header::CACHE_CONTROL,"no-cache, no-store")
        .send().map_err(|_|PolicyError::Registry)?;
    if response.status()!=reqwest::StatusCode::OK
        || response.headers().get_all(reqwest::header::CONTENT_ENCODING).iter().any(|v|v.as_bytes()!=b"identity")
        || response.content_length().is_some_and(|n|n>max) {
        return Err(PolicyError::Registry);
    }
    let mut bytes=Vec::new();
    response.take(max+1).read_to_end(&mut bytes).map_err(|_|PolicyError::Registry)?;
    if bytes.len() as u64>max {return Err(PolicyError::Registry);}
    Ok(bytes)
}
pub(super) fn now_unix()->Result<u64,PolicyError> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|PolicyError::Registry)?.as_secs())
}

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

pub(super) fn hex<const N: usize>(s: &str) -> Result<[u8;N], PolicyError> {
    if s.len()!=2*N || !s.is_ascii() { return Err(denied()); }
    let mut out=[0;N];
    for (i,b) in out.iter_mut().enumerate() {
        *b=u8::from_str_radix(&s[2*i..2*i+2],16).map_err(|_| denied())?;
    }
    Ok(out)
}
pub(super) fn read(path: &Path, max: u64) -> Result<Vec<u8>,PolicyError> {
    if !path.is_absolute() || !fs::symlink_metadata(path)?.is_file()
        || protected_component(path) || protected_component(&path.canonicalize()?) {
        return Err(denied());
    }
    let mut bytes=Vec::new();
    fs::File::open(path)?.take(max+1).read_to_end(&mut bytes)?;
    if bytes.len() as u64>max { return Err(denied()); }
    Ok(bytes)
}
pub(super) fn env_path(name: &str) -> Result<PathBuf,PolicyError> {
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

pub(super) fn publication_registry(bytes:&[u8],sig:&Signature,key:&VerifyingKey,now:u64,
    fetch_digest:&str,serve_digest:&str)->Result<(u64,u64,bool),PolicyError>{
    if bytes.len() as u64>MAX_FILE{return Err(PolicyError::Registry);}
    let r=verify_registry(bytes,sig,key,now)?;
    let allowed=r.approval_digests.iter().any(|d|d==fetch_digest)&&r.approval_digests.iter().any(|d|d==serve_digest);
    Ok((r.sequence,r.expires_unix,allowed))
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
    // Remote mode is opt-in, exclusively operator configured, and never
    // falls back to local files or a previously downloaded snapshot.
    let remote=match std::env::var_os("FLUXBYTE_REGISTRY_URL") {
        Some(value)=>Some(endpoint(value.to_str().ok_or(PolicyError::Registry)?)?),
        None=>None,
    };
    let (bytes,sig,snapshot)=if let Some(url)=remote {
        let envelope=fetch(url)?;
        let (bytes,sig)=decode_envelope(&envelope)?;
        (bytes,sig,Some(envelope))
    } else {
        let bytes=read(&env_path("FLUXBYTE_REGISTRY")?,MAX_FILE)?;
        let sig=read(&env_path("FLUXBYTE_REGISTRY_SIGNATURE")?,64)?;
        let sig=Signature::from_bytes(&sig.try_into().map_err(|_|PolicyError::Registry)?);
        (bytes,sig,None)
    };
    let current=now_unix()?;
    if current<now {return Err(PolicyError::Rollback);}
    let now=current;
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
    if let Some(envelope)=snapshot {
        // Single atomic file contains both exact signed bytes and signature.
        // The snapshot is diagnostic only, never a fallback authorization.
        let target=dir.join("remote-registry.json");
        match fs::symlink_metadata(&target) {
            Ok(m) if !m.is_file()=>return Err(PolicyError::Registry),
            Ok(_)=>{},
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e.into()),
        }
        let mut tmp=tempfile::NamedTempFile::new_in(&dir)?;
        tmp.write_all(&envelope)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&target).map_err(|e|e.error)?;
        #[cfg(unix)]
        fs::File::open(&dir)?.sync_all()?;
    }
    if !registry.approval_digests.iter().any(|v| v==approval_digest) { return Err(PolicyError::Registry); }
    ledger.package(package,version,manifest)?;
    ledger.save(&dir,&path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;
    // Real TLS on loopback; test-only root, never configured by production.
    fn tls_response(response:Vec<u8>)->Result<Vec<u8>,PolicyError> {
        use std::{net::TcpListener,sync::Arc};
        use rustls::{ServerConfig,ServerConnection,StreamOwned,pki_types::PrivatePkcs8KeyDer};
        let generated=rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let root=generated.cert.der().clone();
        let private=PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into();
        let config=ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions().unwrap().with_no_client_auth()
            .with_single_cert(vec![root.clone()],private).unwrap();
        let listener=TcpListener::bind("127.0.0.1:0").unwrap();
        let port=listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let worker=std::thread::spawn(move|| {
            let deadline=std::time::Instant::now()+Duration::from_secs(8);
            let tcp=loop {
                match listener.accept() {
                    Ok((tcp,_))=>break tcp,
                    Err(e) if e.kind()==std::io::ErrorKind::WouldBlock && std::time::Instant::now()<deadline=>
                        std::thread::sleep(Duration::from_millis(10)),
                    Err(e)=>panic!("TLS fixture accept: {e}"),
                }
            };
            tcp.set_nonblocking(false).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut stream=StreamOwned::new(ServerConnection::new(Arc::new(config)).unwrap(),tcp);
            let mut request=Vec::new();
            while !request.ends_with(b"\r\n\r\n") && request.len()<8192 {
                let mut byte=[0];
                stream.read_exact(&mut byte).expect("TLS fixture request read");
                request.push(byte[0]);
            }
            assert!(request.starts_with(b"GET /registry HTTP/1.1\r\n"));
            let _=stream.write_all(&response);
            stream.conn.send_close_notify();
            let _=stream.flush();
        });
        let client=client_builder().add_root_certificate(reqwest::Certificate::from_der(root.as_ref()).unwrap())
            .resolve("localhost",std::net::SocketAddr::from(([127,0,0,1],port))).build().unwrap();
        let result=fetch_with_client(&client,endpoint(&format!("https://localhost:{port}/registry")).unwrap());
        worker.join().unwrap();
        result
    }
    #[test]
    fn real_https_transport_rejects_redirect_encoding_and_oversize() {
        assert_eq!(tls_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec()).unwrap(),b"{}");
        for response in [
            b"HTTP/1.1 302 Found\r\nLocation: https://localhost:1/registry\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec(),
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",MAX_ENVELOPE+1).into_bytes(),
        ] {
            assert!(tls_response(response).is_err());
        }
    }
    #[test]
    fn remote_endpoint_policy() {
        for bad in ["http://example.invalid/registry","https://user@example.invalid/registry",
            "https://example.invalid/registry?token=x","https://example.invalid/registry#x",
            "https://cdn.steamcontent.com/registry","file:///tmp/registry"] {
            assert!(endpoint(bad).is_err(),"{bad}");
        }
        assert!(endpoint("https://example.invalid/registry").is_ok());
    }
    #[test]
    fn envelope_exact_bytes_and_bounds() {
        let key=SigningKey::from_bytes(&[23;32]);
        let original=r#"{"schema":1,"sequence":2,"issued_unix":100,"expires_unix":200,"approval_digests":[]}"#;
        let mut message=b"fluxbyte-approval-registry-v1\0".to_vec();
        message.extend_from_slice(original.as_bytes());
        let signature=key.sign(&message).to_bytes().iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join("");
        let envelope=serde_json::json!({"registry":original,"signature":signature});
        let encoded=serde_json::to_vec(&envelope).unwrap();
        let (bytes,sig)=decode_envelope(&encoded).unwrap();
        assert_eq!(bytes,original.as_bytes());
        assert!(verify_registry(&bytes,&sig,&key.verifying_key(),150).is_ok());
        let mut altered=envelope.clone();altered["registry"]="{}".into();
        let (bytes,sig)=decode_envelope(&serde_json::to_vec(&altered).unwrap()).unwrap();
        assert!(verify_registry(&bytes,&sig,&key.verifying_key(),150).is_err());
        let mut unknown=envelope.clone();unknown["url"]="https://example.invalid".into();
        assert!(decode_envelope(&serde_json::to_vec(&unknown).unwrap()).is_err());
        assert!(decode_envelope(&vec![0;MAX_ENVELOPE as usize+1]).is_err());
        let mut large=envelope;large["registry"]="x".repeat(MAX_FILE as usize+1).into();
        assert!(decode_envelope(&serde_json::to_vec(&large).unwrap()).is_err());
    }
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
