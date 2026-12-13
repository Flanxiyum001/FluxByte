//! Experimental recipient-authenticated HTTPS directory serving. Only
//! loopback listeners are supported until operational threat review.
use super::{canonical_dir,directory,registry,PolicyError};
use crate::{peer::DeadlineSocket,valid_hash};
use ed25519_dalek::{Signature,VerifyingKey};
use rustls::{RootCertStore,ServerConfig,ServerConnection,StreamOwned,pki_types::{CertificateDer,PrivateKeyDer}};
use serde::Deserialize;
use std::{fs,io::{self,Cursor,Read,Write},net::{SocketAddr,TcpListener,TcpStream},path::{Path,PathBuf},
    sync::Arc,thread,time::{Duration,Instant}};
use zeroize::Zeroizing;

const MAX_REQUEST:usize=8192;
const MAX_CONNECTIONS:u32=64;
const MAX_SESSION:Duration=Duration::from_secs(300);
fn deny()->PolicyError{PolicyError::Registry}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryServiceConfig{
    pub bind:SocketAddr,
    pub server_cert:PathBuf,
    pub server_key:PathBuf,
    pub recipient_trust:PathBuf,
    pub recipient_cert_blake3:String,
    pub authority_key:PathBuf,
    pub directory_file:PathBuf,
    pub registry_file:PathBuf,
    pub registry_signature:PathBuf,
    pub state:PathBuf,
    pub scope_blake3:String,
    pub fetch_approval_digest:String,
    pub serve_approval_digest:String,
    pub max_connections:u32,
}
impl DirectoryServiceConfig{
    pub fn load(path:&Path)->Result<Self,PolicyError>{
        serde_json::from_slice(&registry::read(path,16*1024)?).map_err(|_|deny())
    }
    fn validate(&self)->Result<(),PolicyError>{
        if !self.bind.ip().is_loopback()||self.bind.port()==0||!(1..=MAX_CONNECTIONS).contains(&self.max_connections)
            ||self.fetch_approval_digest==self.serve_approval_digest
            ||[&self.recipient_cert_blake3,&self.scope_blake3,&self.fetch_approval_digest,&self.serve_approval_digest].iter().any(|v|!valid_hash(v)){
            return Err(deny());
        }
        Ok(())
    }
}
fn certs(path:&Path)->Result<Vec<CertificateDer<'static>>,PolicyError>{
    let bytes=registry::read(path,64*1024)?;
    let result=rustls_pemfile::certs(&mut Cursor::new(bytes)).collect::<Result<Vec<_>,_>>()?;
    if result.is_empty()||result.len()>4{return Err(deny());}Ok(result)
}
fn private(path:&Path)->Result<(),PolicyError>{
    #[cfg(unix)]{
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(path)?.permissions().mode()&0o077!=0{return Err(deny());}
    }
    #[cfg(not(unix))]
    let _=path;
    Ok(())
}
fn tls_config(chain:Vec<CertificateDer<'static>>,key:PrivateKeyDer<'static>,trust:CertificateDer<'static>)->Result<Arc<ServerConfig>,PolicyError>{
    let provider=Arc::new(rustls::crypto::ring::default_provider());
    let mut roots=RootCertStore::empty();roots.add(trust).map_err(|_|deny())?;
    let verifier=rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots),provider.clone())
        .build().map_err(|_|deny())?;
    let mut cfg=ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13]).map_err(|_|deny())?
        .with_client_cert_verifier(verifier).with_single_cert(chain,key).map_err(|_|deny())?;
    cfg.alpn_protocols=vec![b"http/1.1".to_vec()];
    cfg.send_tls13_tickets=0;
    cfg.max_early_data_size=0;
    Ok(Arc::new(cfg))
}
fn request<R:Read>(input:&mut R)->io::Result<()>{
    let mut bytes=Vec::new();
    while !bytes.ends_with(b"\r\n\r\n"){
        if bytes.len()>=MAX_REQUEST{return Err(io::Error::new(io::ErrorKind::InvalidData,"request limit"));}
        let mut b=[0];input.read_exact(&mut b)?;bytes.push(b[0]);
    }
    let invalid=||io::Error::new(io::ErrorKind::InvalidData,"unsupported directory request");
    let text=std::str::from_utf8(&bytes).map_err(|_|invalid())?;
    let mut lines=text.trim_end_matches("\r\n").split("\r\n");
    if lines.next()!=Some("GET /directory HTTP/1.1"){return Err(invalid());}
    let mut host=false;
    for line in lines{
        let (name,value)=line.split_once(':').ok_or_else(invalid)?;
        if name.is_empty()||!name.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')
            ||value.bytes().any(|b|b<32||b==127){return Err(invalid());}
        if name.eq_ignore_ascii_case("host"){
            if host||value.trim().is_empty(){return Err(invalid());}host=true;
        }
        if ["content-length","transfer-encoding","upgrade","expect","authorization","cookie"].iter().any(|n|name.eq_ignore_ascii_case(n)){
            return Err(invalid());
        }
    }
    if !host{return Err(invalid());}Ok(())
}
fn response<W:Write>(out:&mut W,body:Option<&[u8]>)->io::Result<()>{
    let (status,body)=match body{Some(b)=>("200 OK",b),None=>("403 Forbidden",b"".as_slice())};
    write!(out,"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len())?;
    out.write_all(body)?;out.flush()
}
fn load_body(cfg:&DirectoryServiceConfig,state:&Path,key:&VerifyingKey)->Result<Vec<u8>,PolicyError>{
    let now=registry::now_unix()?;
    let registry_bytes=registry::read(&cfg.registry_file,2*1024*1024)?;
    let sig=Signature::from_bytes(&registry::read(&cfg.registry_signature,64)?.try_into().map_err(|_|deny())?);
    let (seq,expiry,allowed)=registry::publication_registry(&registry_bytes,&sig,key,now,&cfg.fetch_approval_digest,&cfg.serve_approval_digest)?;
    let authority=blake3::hash(&key.to_bytes()).to_hex().to_string();
    directory::persist_observation(state,&authority,"registry-v1",seq,&blake3::hash(&registry_bytes).to_hex().to_string(),now)?;
    if !allowed{return Err(deny());}
    let body=registry::read(&cfg.directory_file,directory::MAX_BYTES*4)?;
    let (raw,sig)=directory::parse_envelope(&body)?;
    let d=directory::verify(&raw,&sig,key,now)?;
    if directory::scope(&d)!=cfg.scope_blake3||d.expires_unix>expiry{return Err(deny());}
    directory::persist_observation(state,&authority,&cfg.scope_blake3,d.sequence,&blake3::hash(&raw).to_hex().to_string(),now)?;
    if d.peers.len()!=1||d.peers[0].approval_digest!=cfg.fetch_approval_digest{return Err(deny());}
    let after=registry::now_unix()?;
    if after<now||after>=d.expires_unix{return Err(deny());}
    Ok(body)
}
fn handle(tcp:TcpStream,tls:Arc<ServerConfig>,pin:&str,body:impl FnOnce()->Result<Vec<u8>,PolicyError>,timeout:Duration)->Result<(),PolicyError>{
    tcp.set_nonblocking(false)?;
    let conn=ServerConnection::new(tls).map_err(|_|deny())?;
    let mut stream=StreamOwned::new(conn,DeadlineSocket::with_timeout(tcp,timeout));
    while stream.conn.is_handshaking(){stream.conn.complete_io(&mut stream.sock)?;}
    let leaf=stream.conn.peer_certificates().and_then(|c|c.first()).ok_or_else(deny)?;
    if blake3::hash(leaf.as_ref()).to_hex().as_str()!=pin{return Err(deny());}
    request(&mut stream)?;
    let body=body().ok();
    response(&mut stream,body.as_deref())?;
    stream.conn.send_close_notify();stream.flush()?;
    Ok(())
}
/// Single-recipient loopback HTTPS service. No signing seed, registration,
/// route selection or file path controlled by the requester.
pub fn serve_directory(cfg:DirectoryServiceConfig)->Result<(),PolicyError>{
    cfg.validate()?;
    let state=canonical_dir(&cfg.state)?;
    if state.file_name().and_then(|s|s.to_str())!=Some("fluxbyte-directory-service-state"){return Err(deny());}
    private(&state)?;
    let authority=registry::read(&cfg.authority_key,64)?;
    let key=VerifyingKey::from_bytes(&registry::hex::<32>(std::str::from_utf8(&authority).map_err(|_|deny())?)?).map_err(|_|deny())?;
    let chain=certs(&cfg.server_cert)?;
    private(&cfg.server_key)?;
    let key_bytes=Zeroizing::new(registry::read(&cfg.server_key,64*1024)?);
    let private_key=rustls_pemfile::private_key(&mut Cursor::new(key_bytes.as_slice()))?.ok_or_else(deny)?;
    let mut trust=certs(&cfg.recipient_trust)?;
    if trust.len()!=1{return Err(deny());}
    let tls=tls_config(chain,private_key,trust.remove(0))?;
    let listener=TcpListener::bind(cfg.bind)?;
    listener.set_nonblocking(true)?;
    let deadline=Instant::now()+MAX_SESSION;
    let mut connections=0;
    while connections<cfg.max_connections{
        let Some(left)=deadline.checked_duration_since(Instant::now()).filter(|d|!d.is_zero())else{break;};
        match listener.accept(){
            Ok((tcp,addr))=>{
                connections+=1;
                if addr.ip().is_loopback(){
                    let _=handle(tcp,tls.clone(),&cfg.recipient_cert_blake3,||load_body(&cfg,&state,&key),left.min(Duration::from_secs(5)));
                }
            }
            Err(e) if e.kind()==io::ErrorKind::WouldBlock=>thread::sleep(left.min(Duration::from_millis(50))),
            Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
            Err(e)=>return Err(e.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn exact_request_route_and_bounds(){
        assert!(request(&mut b"GET /directory HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: identity\r\n\r\n".as_slice()).is_ok());
        for bad in ["GET /other HTTP/1.1\r\nHost: localhost\r\n\r\n","GET /directory?x=1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "POST /directory HTTP/1.1\r\nHost: localhost\r\n\r\n","GET /directory HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
            "GET /directory HTTP/1.1\r\nHost: localhost\r\nHost: other\r\n\r\n"]{
            assert!(request(&mut bad.as_bytes()).is_err());
        }
        assert!(request(&mut vec![b'a';MAX_REQUEST+1].as_slice()).is_err());
    }
    #[test]
    fn directory_body_revalidates_registry_and_refuses_revocation_rollback(){
        use ed25519_dalek::{Signer,SigningKey};
        use serde_json::json;
        let tmp=tempfile::tempdir().unwrap();
        let state=tmp.path();
        let key=SigningKey::from_bytes(&[24;32]);
        let now=registry::now_unix().unwrap();
        let fetch="a".repeat(64);let serve="b".repeat(64);
        let d=directory::Directory{schema:1,sequence:1,issued_unix:now,expires_unix:now+120,
            distribution:"independent".into(),package:"indie".into(),manifest_blake3:"c".repeat(64),
            recipient:"46.33.32.1".parse().unwrap(),peers:vec![directory::Entry{
                approval_digest:fetch.clone(),server:"45.33.32.1:7443".parse().unwrap(),
                server_cert_blake3:"d".repeat(64),token_blake3:"e".repeat(64)}]};
        let cfg=DirectoryServiceConfig{
            bind:"127.0.0.1:7443".parse().unwrap(),server_cert:state.join("unused-cert"),
            server_key:state.join("unused-key"),recipient_trust:state.join("unused-trust"),
            recipient_cert_blake3:"f".repeat(64),authority_key:state.join("unused-authority"),
            directory_file:state.join("directory.json"),registry_file:state.join("registry.json"),
            registry_signature:state.join("registry.sig"),state:state.to_owned(),
            scope_blake3:directory::scope(&d),fetch_approval_digest:fetch.clone(),
            serve_approval_digest:serve.clone(),max_connections:3};
        let raw=serde_json::to_vec(&d).unwrap();
        let mut signed=directory::DOMAIN.to_vec();signed.extend_from_slice(&raw);
        let hex=key.sign(&signed).to_bytes().iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join("");
        let envelope=serde_json::to_vec(&json!({"directory":String::from_utf8(raw).unwrap(),"signature":hex})).unwrap();
        fs::write(&cfg.directory_file,&envelope).unwrap();
        let publish_registry=|sequence:u64,allowed:bool|{
            let grants=if allowed{vec![fetch.clone(),serve.clone()]}else{vec![fetch.clone()]};
            let bytes=serde_json::to_vec(&json!({"schema":1,"sequence":sequence,"issued_unix":now,
                "expires_unix":now+240,"approval_digests":grants})).unwrap();
            let mut signed=b"fluxbyte-approval-registry-v1\0".to_vec();signed.extend_from_slice(&bytes);
            fs::write(&cfg.registry_file,&bytes).unwrap();
            fs::write(&cfg.registry_signature,key.sign(&signed).to_bytes()).unwrap();
        };
        publish_registry(1,true);
        assert_eq!(load_body(&cfg,state,&key.verifying_key()).unwrap(),envelope);
        publish_registry(2,false);
        assert!(load_body(&cfg,state,&key.verifying_key()).is_err());
        publish_registry(1,true);
        assert!(load_body(&cfg,state,&key.verifying_key()).is_err());
        publish_registry(3,true);
        assert!(load_body(&cfg,state,&key.verifying_key()).is_ok());
    }
    #[test]
    fn actual_tls_requires_recipient_certificate_and_exact_leaf_pin(){
        let server=rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let recipient=rcgen::generate_simple_self_signed(vec!["recipient".into()]).unwrap();
        let root=server.cert.der().clone();
        let leaf=recipient.cert.der().clone();
        let pin=blake3::hash(leaf.as_ref()).to_hex().to_string();
        let pem=format!("{}{}",recipient.cert.pem(),recipient.signing_key.serialize_pem());
        let tls=tls_config(vec![root.clone()],rustls::pki_types::PrivatePkcs8KeyDer::from(server.signing_key.serialize_der()).into(),leaf).unwrap();
        for (identity,correct_pin) in [(true,true),(true,false),(false,true)]{
            let listener=TcpListener::bind("127.0.0.1:0").unwrap();
            let addr=listener.local_addr().unwrap();
            let tls=tls.clone();let pin=if correct_pin{pin.clone()}else{"0".repeat(64)};
            let worker=thread::spawn(move||{
                listener.set_nonblocking(true).unwrap();
                let deadline=Instant::now()+Duration::from_secs(6);
                let tcp=loop{match listener.accept(){
                    Ok((tcp,_))=>break tcp,
                    Err(e) if e.kind()==io::ErrorKind::WouldBlock&&Instant::now()<deadline=>thread::sleep(Duration::from_millis(10)),
                    Err(e)=>panic!("TLS fixture accept: {e}")
                }};
                handle(tcp,tls,&pin,||Ok(b"verified".to_vec()),Duration::from_secs(5))
            });
            let mut client=reqwest::blocking::Client::builder().use_rustls_tls().no_proxy().https_only(true)
                .tls_built_in_root_certs(false).add_root_certificate(reqwest::Certificate::from_der(root.as_ref()).unwrap())
                .resolve("localhost",addr).timeout(Duration::from_secs(5)).http1_only();
            if identity{client=client.identity(reqwest::Identity::from_pem(pem.as_bytes()).unwrap());}
            let result=client.build().unwrap().get(format!("https://localhost:{}/directory",addr.port())).send()
                .and_then(|r|r.error_for_status()).and_then(|r|r.bytes());
            if identity&&correct_pin{assert_eq!(result.unwrap().as_ref(),b"verified");assert!(worker.join().unwrap().is_ok());}
            else{assert!(result.is_err());assert!(worker.join().unwrap().is_err());}
        }
    }
}
