//! Explicit paired peer transfers. No public swarm or automatic WAN discovery.
//! TLS authenticates the server; a random, out-of-band shared secret authorizes
//! one recipient. The publisher manifest is independently verified on both ends.
use crate::delivery::{Cache, ChunkSource, DeliveryError};
use crate::policy::{DirectWanPermit,DiscoveredPeer};
use crate::bandwidth::{PayloadRate,PacedReader};
use crate::{valid_hash, verify_chunk, Chunk, VerifiedManifest, MAX_CHUNK};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"FBP1";
const ALPN: &[u8] = b"fluxbyte-peer/1";
const TIMEOUT: Duration = Duration::from_secs(20);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONNECTIONS: u32 = 100_000;

/// 32 cryptographically random bytes, exchanged privately out of band.
/// Never log or pass the token as a command-line argument.
pub struct ShareToken(Zeroizing<[u8; 32]>);
impl ShareToken {
    pub fn new(bytes: [u8; 32]) -> Result<Self, DeliveryError> {
        if bytes.iter().all(|&b| b == 0) { return Err(DeliveryError::Peer); }
        Ok(Self(Zeroizing::new(bytes)))
    }
}

fn private_ip(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v) if v.is_private() || v.is_loopback())
}

/// Explicit private mesh VPN address range. This is not proof of tunnel identity.
pub fn overlay_ip(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v) if v.octets()[0] == 100 && (64..=127).contains(&v.octets()[1]))
}

/// Deliberately conservative public IPv4-only direct pairing. No broadcast,
/// private, link-local, multicast, reserved or common special-use networks.
pub fn direct_wan_ip(ip:IpAddr)->bool {
    let IpAddr::V4(v)=ip else{return false;};
    let [a,b,c,_]=v.octets();
    if a==0 || a==10 || a==127 || a>=224 || (a==100 && (64..=127).contains(&b))
        || (a==169 && b==254) || (a==172 && (16..=31).contains(&b))
        || (a==192 && (b==0 || b==168 || (b==88 && c==99)))
        || (a==198 && (b==18 || b==19 || (b==51 && c==100)))
        || (a==203 && b==0 && c==113) {return false;}
    true
}
fn endpoint_ok(addr: SocketAddr) -> bool {
    private_ip(addr.ip()) && addr.port() != 0
}

/// Recalculate the remaining timeout before every socket operation, including
/// TLS handshakes. This bounds slow clients that drip bytes into a connection.
pub(crate) struct DeadlineSocket {
    socket: TcpStream,
    deadline: Instant,
}
impl DeadlineSocket {
    fn new(socket: TcpStream) -> Self { Self::with_timeout(socket,TIMEOUT) }
    pub(crate) fn with_timeout(socket:TcpStream,timeout:Duration)->Self{
        Self{socket,deadline:Instant::now()+timeout}
    }
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline.checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "peer deadline"))
    }
}
impl Read for DeadlineSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        self.socket.read(buf)
    }
}
impl Write for DeadlineSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.flush()
    }
}

fn client_config(root: CertificateDer<'static>) -> Result<Arc<ClientConfig>, DeliveryError> {
    let mut roots = RootCertStore::empty();
    roots.add(root).map_err(|_| DeliveryError::Peer)?;
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13]).map_err(|_| DeliveryError::Peer)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    // Never send request credentials as replayable early data.
    cfg.enable_early_data = false;
    cfg.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(cfg))
}

pub struct PeerSource {
    addr: SocketAddr,
    name: ServerName<'static>,
    config: Arc<ClientConfig>,
    token: ShareToken,
    expected_leaf:Option<String>,
    directory:Option<Arc<DiscoveredPeer>>,
}
impl PeerSource {
    /// Only explicit IPv4 private/loopback addresses. The dedicated trust
    /// certificate and server name must be independently verified by the user.
    pub fn new(addr: SocketAddr, name: &str, root: CertificateDer<'static>, token: ShareToken)
        -> Result<Self, DeliveryError>
    {
        if !endpoint_ok(addr) { return Err(DeliveryError::Peer); }
        Self::paired(addr, name, root, token)
    }
    /// Caller must independently configure and authenticate a private mesh VPN.
    pub fn new_overlay(addr: SocketAddr, name: &str, root: CertificateDer<'static>, token: ShareToken) -> Result<Self, DeliveryError> {
        if !overlay_ip(addr.ip()) || addr.port() == 0 { return Err(DeliveryError::Peer); }
        Self::paired(addr, name, root, token)
    }
    /// Public transport only with an exact authority-approved endpoint and
    /// certificate/token pairing; no DNS endpoint discovery.
    pub fn new_direct(permit:&DirectWanPermit,name:&str,root:CertificateDer<'static>,token:ShareToken)->Result<Self,DeliveryError>{
        if permit.serving || !direct_wan_ip(permit.server.ip()) || permit.server.port()==0
            || permit.server_cert_blake3!=blake3::hash(root.as_ref()).to_hex().as_str()
            || permit.token_blake3!=blake3::hash(token.0.as_ref()).to_hex().as_str(){
            return Err(DeliveryError::Peer);
        }
        let mut source=Self::paired(permit.server,name,root,token)?;
        source.expected_leaf=Some(permit.server_cert_blake3.clone());
        Ok(source)
    }
    pub fn new_discovered(peer:Arc<DiscoveredPeer>,name:&str,root:CertificateDer<'static>,token:ShareToken)->Result<Self,DeliveryError>{
        if peer.stopped(){return Err(DeliveryError::Cancelled);}
        let mut source=Self::new_direct(peer.permit(),name,root,token)?;
        source.directory=Some(peer);
        Ok(source)
    }
    fn paired(addr: SocketAddr, name: &str, root: CertificateDer<'static>, token: ShareToken) -> Result<Self, DeliveryError> {
        let name = ServerName::try_from(name.to_owned()).map_err(|_| DeliveryError::Peer)?;
        Ok(Self { addr, name, config: client_config(root)?, token,expected_leaf:None,directory:None })
    }
}
impl PeerSource {
    pub(crate) fn fetch_inner(&self,chunk:&Chunk,rate:Option<&PayloadRate>,stop:&dyn Fn()->bool)->Result<Vec<u8>,DeliveryError>{
        let cancelled=||stop()||self.directory.as_ref().is_some_and(|peer|peer.stopped());
        if cancelled(){return Err(DeliveryError::Cancelled);}
        if !valid_hash(&chunk.hash) || chunk.size == 0 || chunk.size as usize > MAX_CHUNK {
            return Err(DeliveryError::Peer);
        }
        let tcp = TcpStream::connect_timeout(&self.addr, CONNECT_TIMEOUT)?;
        let connection = ClientConnection::new(self.config.clone(), self.name.clone())
            .map_err(|_| DeliveryError::Peer)?;
        let mut stream = StreamOwned::new(connection, DeadlineSocket::new(tcp));
        // Explicitly finish the TLS handshake before sending the bearer token.
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock)?;
        }
        if stream.conn.alpn_protocol() != Some(ALPN) { return Err(DeliveryError::Peer); }
        if let Some(expected)=self.expected_leaf.as_deref(){
            let leaf=stream.conn.peer_certificates().and_then(|chain|chain.first()).ok_or(DeliveryError::Peer)?;
            if blake3::hash(leaf.as_ref()).to_hex().as_str()!=expected{return Err(DeliveryError::Peer);}
        }
        if cancelled(){return Err(DeliveryError::Cancelled);}
        stream.write_all(MAGIC)?;
        stream.write_all(self.token.0.as_ref())?;
        stream.write_all(chunk.hash.as_bytes())?;
        stream.flush()?;
        let mut length = [0; 4];
        stream.read_exact(&mut length)?;
        if u32::from_be_bytes(length) != chunk.size { return Err(DeliveryError::Peer); }
        let mut data = vec![0; chunk.size as usize];
        if let Some(rate)=rate{PacedReader::new(&mut stream,rate,&cancelled).read_exact(&mut data)?;}
        else{stream.read_exact(&mut data)?;}
        if cancelled(){return Err(DeliveryError::Cancelled);}
        verify_chunk(chunk, &data)?;
        Ok(data)
    }
}
impl ChunkSource for PeerSource {
    fn fetch(&self,chunk:&Chunk)->Result<Vec<u8>,DeliveryError>{self.fetch_inner(chunk,None,&||false)}
    fn fetch_paced(&self,chunk:&Chunk,rate:&PayloadRate,stop:&dyn Fn()->bool)->Result<Vec<u8>,DeliveryError>{self.fetch_inner(chunk,Some(rate),stop)}
}

/// Explicit sharing session. No scan of the host or arbitrary path requests.
/// Shares only chunks in one independently verified manifest and present in
/// the private verified cache. Operator must already have redistribution rights.
pub struct PeerServer {
    config: Arc<ServerConfig>,
    token: ShareToken,
    allowed: HashMap<String, Chunk>,
    cache: Cache,
    remaining_bytes: u64,
    certificate_blake3:String,
    certificate_count:usize,
}

impl PeerServer {
    pub fn new(
        manifest: &VerifiedManifest, cache: Cache, certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>, token: ShareToken, upload_budget: u64,
    ) -> Result<Self, DeliveryError> {
        if upload_budget == 0 || certs.is_empty() { return Err(DeliveryError::Peer); }
        let certificate_blake3=blake3::hash(certs[0].as_ref()).to_hex().to_string();
        let certificate_count=certs.len();
        let mut config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13]).map_err(|_| DeliveryError::Peer)?
            .with_no_client_auth()
            .with_single_cert(certs, key).map_err(|_| DeliveryError::Peer)?;
        config.alpn_protocols = vec![ALPN.to_vec()];
        config.max_early_data_size = 0;
        config.send_tls13_tickets = 0;
        let allowed = manifest.plan().into_iter().map(|c| (c.hash.clone(), c.clone())).collect();
        Ok(Self { config: Arc::new(config), token, allowed, cache, remaining_bytes: upload_budget,certificate_blake3,certificate_count })
    }

    pub fn remaining_bytes(&self) -> u64 { self.remaining_bytes }

    fn serve_one(&mut self, tcp: TcpStream, recipient: Option<IpAddr>, stop: &dyn Fn()->bool) -> Result<(), DeliveryError> {
        if stop() { return Err(DeliveryError::Cancelled); }
        let remote = tcp.peer_addr()?.ip();
        if !recipient.map_or_else(|| private_ip(remote), |allowed| remote == allowed) { return Err(DeliveryError::Peer); }
        let connection = ServerConnection::new(self.config.clone()).map_err(|_| DeliveryError::Peer)?;
        let mut stream = StreamOwned::new(connection, DeadlineSocket::new(tcp));
        while stream.conn.is_handshaking() { stream.conn.complete_io(&mut stream.sock)?; }
        if stream.conn.alpn_protocol() != Some(ALPN) { return Err(DeliveryError::Peer); }
        if stop() { return Err(DeliveryError::Cancelled); }
        let mut request = Zeroizing::new([0u8; 100]);
        stream.read_exact(request.as_mut())?;
        // Unauthorized callers and unknown hashes receive the same empty reply.
        let permitted = &request[..4] == MAGIC
            && bool::from(request[4..36].ct_eq(self.token.0.as_ref()));
        let hash = std::str::from_utf8(&request[36..]).ok();
        let payload = if permitted {
            hash.and_then(|h| self.allowed.get(h))
                .filter(|c| u64::from(c.size) <= self.remaining_bytes)
                .and_then(|c| self.cache.read(c).ok().flatten())
        } else { None };
        if stop() { return Err(DeliveryError::Cancelled); }
        if let Some(data) = payload {
            // Charge before writing, including failed or interrupted sends.
            self.remaining_bytes -= data.len() as u64;
            stream.write_all(&(data.len() as u32).to_be_bytes())?;
            for part in data.chunks(64 * 1024) {
                if stop() { return Err(DeliveryError::Cancelled); }
                stream.write_all(part)?;
            }
        } else {
            stream.write_all(&0u32.to_be_bytes())?;
        }
        stream.flush()?;
        Ok(())
    }

    /// Sequential, bounded connection count and total payload allowance.
    /// Explicit start only, no background service, UPnP, relay or port forwarding.
    /// Waits for incoming connections until the allowance or count is exhausted;
    /// the operator can stop it at any time (Ctrl-C in the CLI).
    pub fn serve(&mut self, listener: TcpListener, max_connections: u32) -> Result<(), DeliveryError> {
        if !private_ip(listener.local_addr()?.ip()) || max_connections == 0 || max_connections > MAX_CONNECTIONS {
            return Err(DeliveryError::Peer);
        }
        self.serve_observed(listener,max_connections,&||false)
    }
    pub fn serve_observed(&mut self,listener:TcpListener,max_connections:u32,stop:&dyn Fn()->bool)->Result<(),DeliveryError>{
        if !private_ip(listener.local_addr()?.ip()) || !(1..=MAX_CONNECTIONS).contains(&max_connections) {return Err(DeliveryError::Peer);}
        self.serve_bounded(listener,max_connections,None,stop)
    }
    /// WAN mode requires an explicit overlay bind address and one recipient.
    pub fn serve_overlay(&mut self, listener: TcpListener, max_connections: u32, recipient: IpAddr) -> Result<(), DeliveryError> {
        let local = listener.local_addr()?.ip();
        if !overlay_ip(local) || !overlay_ip(recipient) || local == recipient || max_connections == 0 || max_connections > MAX_CONNECTIONS {
            return Err(DeliveryError::Peer);
        }
        self.serve_overlay_observed(listener,max_connections,recipient,&||false)
    }
    pub fn serve_overlay_observed(&mut self,listener:TcpListener,max_connections:u32,recipient:IpAddr,stop:&dyn Fn()->bool)->Result<(),DeliveryError>{
        let local=listener.local_addr()?.ip();
        if !overlay_ip(local)||!overlay_ip(recipient)||local==recipient||!(1..=MAX_CONNECTIONS).contains(&max_connections){return Err(DeliveryError::Peer);}
        self.serve_bounded(listener,max_connections,Some(recipient),stop)
    }
    /// Direct public IPv4 mode: a single exact remote IP, one leaf
    /// certificate, one separately exchanged token and a bounded allowance.
    /// No wildcard binding, port mapping or public advertisements.
    pub fn serve_direct_observed(&mut self,listener:TcpListener,permit:&DirectWanPermit,
        max_connections:u32,stop:&dyn Fn()->bool)->Result<(),DeliveryError>{
        if !permit.serving || listener.local_addr()?!=permit.server
            || !direct_wan_ip(permit.server.ip()) || !direct_wan_ip(permit.recipient)
            || permit.server.ip()==permit.recipient || !(1..=256).contains(&max_connections)
            || self.certificate_count!=1 || self.certificate_blake3!=permit.server_cert_blake3
            || permit.token_blake3!=blake3::hash(self.token.0.as_ref()).to_hex().as_str(){
            return Err(DeliveryError::Peer);
        }
        self.serve_bounded(listener,max_connections,Some(permit.recipient),stop)
    }
    fn serve_bounded(&mut self, listener: TcpListener, max_connections: u32, recipient: Option<IpAddr>,stop:&dyn Fn()->bool) -> Result<(), DeliveryError> {
        listener.set_nonblocking(true)?;
        for _ in 0..max_connections {
            if stop(){return Err(DeliveryError::Cancelled);}
            if self.remaining_bytes == 0 { break; }
            let tcp=loop {
                if stop(){return Err(DeliveryError::Cancelled);}
                match listener.accept(){
                    Ok((tcp,_))=>break tcp,
                    Err(e) if e.kind()==io::ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(100)),
                    Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
                    Err(e)=>return Err(e.into()),
                }
            };
            tcp.set_nonblocking(false)?;
            // Failures do not crash the service. Never log credentials or hashes.
            let _ = self.serve_one(tcp, recipient,stop);
            if stop(){return Err(DeliveryError::Cancelled);}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Manifest, delivery::{deliver, Selection}};
    use ed25519_dalek::{Signer, SigningKey};
    use rustls::pki_types::PrivatePkcs8KeyDer;

    fn chunk(data: &[u8]) -> Chunk {
        Chunk { hash: blake3::hash(data).to_hex().to_string(), size: data.len() as u32, startup: true }
    }
    fn manifest(c: Chunk) -> VerifiedManifest {
        let key = SigningKey::from_bytes(&[42; 32]); // test only
        let data = serde_json::to_vec(&Manifest { schema: 1, package: "peer-fixture".into(), version: 1, chunks: vec![c] }).unwrap();
        let mut msg = b"fluxbyte-manifest-v1\0".to_vec();
        msg.extend_from_slice(&data);
        VerifiedManifest::verify(&data, &key.sign(&msg), &key.verifying_key(), "peer-fixture", 1).unwrap()
    }
    fn token(b: u8) -> ShareToken { ShareToken::new([b; 32]).unwrap() }
    fn fixture(budget: u64, count: u32) -> (PeerSource, CertificateDer<'static>, SocketAddr, std::thread::JoinHandle<u64>) {
        let tmp = tempfile::tempdir().unwrap();
        let c = chunk(b"boot");
        let m = manifest(c.clone());
        std::fs::write(tmp.path().join(&c.hash), b"boot").unwrap();
        // Cached but not in the approved manifest: must not be exposed.
        std::fs::write(tmp.path().join(chunk(b"private").hash), b"private").unwrap();
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let root = generated.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let source = PeerSource::new(addr, "localhost", root.clone(), token(7)).unwrap();
        let mut server = PeerServer::new(&m, Cache::open(tmp.path()).unwrap(), vec![root.clone()], key, token(7), budget).unwrap();
        let worker = std::thread::spawn(move || {
            server.serve(listener, count).unwrap();
            drop(tmp);
            server.remaining_bytes()
        });
        (source, root, addr, worker)
    }

    #[test]
    fn direct_wan_address_policy_rejects_nonpublic_and_special_use(){
        for ip in ["0.0.0.0","10.0.0.1","127.0.0.1","100.64.0.1","169.254.1.1","172.16.0.1",
            "192.168.1.1","192.0.2.1","192.88.99.1","198.18.0.1","198.51.100.1","203.0.113.1","224.0.0.1",
            "255.255.255.255","::1","::ffff:45.33.32.1"]{
            assert!(!direct_wan_ip(ip.parse().unwrap()),"{ip}");
        }
        assert!(direct_wan_ip("45.33.32.1".parse().unwrap()));
    }
    #[test]
    fn direct_source_requires_matching_permit_certificate_and_token(){
        let generated=rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let root=generated.cert.der().clone();
        let mut permit=DirectWanPermit{server:"45.33.32.1:7443".parse().unwrap(),
            recipient:"46.33.32.1".parse().unwrap(),server_cert_blake3:blake3::hash(root.as_ref()).to_hex().to_string(),
            token_blake3:blake3::hash(&[7;32]).to_hex().to_string(),serving:false};
        assert!(PeerSource::new_direct(&permit,"localhost",root.clone(),token(7)).is_ok());
        assert!(PeerSource::new_direct(&permit,"localhost",root.clone(),token(8)).is_err());
        permit.serving=true;
        assert!(PeerSource::new_direct(&permit,"localhost",root,token(7)).is_err());
    }
    #[test]
    fn observed_server_stops_even_without_connections() {
        use std::sync::atomic::{AtomicBool,Ordering};
        let tmp=tempfile::tempdir().unwrap();
        let m=manifest(chunk(b"boot"));
        let generated=rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key=PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into();
        let mut server=PeerServer::new(&m,Cache::open(tmp.path()).unwrap(),vec![generated.cert.der().clone()],key,token(7),4).unwrap();
        let listener=TcpListener::bind("127.0.0.1:0").unwrap();
        let stopped=Arc::new(AtomicBool::new(false));
        let signal=stopped.clone();
        let worker=std::thread::spawn(move||server.serve_observed(listener,1,&||signal.load(Ordering::Acquire)));
        std::thread::sleep(Duration::from_millis(150));
        stopped.store(true,Ordering::Release);
        assert!(matches!(worker.join().unwrap(),Err(DeliveryError::Cancelled)));
    }
    #[test]
    fn paced_peer_keeps_authentication_and_chunk_verification(){
        let (source,_,_,worker)=fixture(4,1);
        let rate=PayloadRate::new(256).unwrap();
        assert_eq!(source.fetch_paced(&chunk(b"boot"),&rate,&||false).unwrap(),b"boot");
        assert_eq!(worker.join().unwrap(),0);
    }
    #[test]
    fn paired_relay_carries_end_to_end_authenticated_peer_tls(){
        use crate::relay::relay_once;
        let tmp=tempfile::tempdir().unwrap();
        let c=chunk(b"boot");let m=manifest(c.clone());
        std::fs::write(tmp.path().join(&c.hash),b"boot").unwrap();
        let generated=rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let root=generated.cert.der().clone();
        let key=PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into();
        let mut server=PeerServer::new(&m,Cache::open(tmp.path()).unwrap(),vec![root.clone()],key,token(7),4).unwrap();
        let left=TcpListener::bind("127.0.0.1:0").unwrap();
        let right=TcpListener::bind("127.0.0.1:0").unwrap();
        let a=left.local_addr().unwrap();let b=right.local_addr().unwrap();
        let relay=std::thread::spawn(move||relay_once(left,right,1024*1024,Duration::from_secs(10),&||false));
        let worker=std::thread::spawn(move||{
            let stream=TcpStream::connect(b).unwrap();
            server.serve_one(stream,None,&||false).unwrap();
            server.remaining_bytes()
        });
        let mut source=PeerSource::new(a,"localhost",root.clone(),token(7)).unwrap();
        source.expected_leaf=Some(blake3::hash(root.as_ref()).to_hex().to_string());
        assert_eq!(source.fetch(&c).unwrap(),b"boot");
        assert_eq!(worker.join().unwrap(),0);
        assert!(relay.join().unwrap().unwrap().forwarded_wire_bytes>4);
    }
    #[test]
    fn direct_leaf_pin_is_checked_before_token_is_sent(){
        let (mut source,root,_,worker)=fixture(4,1);
        source.expected_leaf=Some(blake3::hash(root.as_ref()).to_hex().to_string());
        assert_eq!(source.fetch(&chunk(b"boot")).unwrap(),b"boot");
        assert_eq!(worker.join().unwrap(),0);
        let (mut source,_,_,worker)=fixture(4,1);
        source.expected_leaf=Some("0".repeat(64));
        assert!(source.fetch(&chunk(b"boot")).is_err());
        assert_eq!(worker.join().unwrap(),4);
    }
    #[test]
    fn loopback_tls_transfer_and_cache() {
        let (source, _, _, worker) = fixture(4, 1);
        let tmp = tempfile::tempdir().unwrap();
        let cache = Cache::open(tmp.path()).unwrap();
        let m = manifest(chunk(b"boot"));
        let result = deliver(&m, &cache, &[&source], Selection::Startup, 4).unwrap();
        assert_eq!(result.stored_bytes, 4);
        assert_eq!(cache.read(&chunk(b"boot")).unwrap().unwrap(), b"boot");
        assert_eq!(worker.join().unwrap(), 0);
    }
    #[test]
    fn wrong_token_and_unlisted_chunk_denied() {
        let (source, root, addr, worker) = fixture(8, 2);
        let wrong = PeerSource::new(addr, "localhost", root, token(9)).unwrap();
        assert!(wrong.fetch(&chunk(b"boot")).is_err());
        assert!(source.fetch(&chunk(b"private")).is_err());
        assert_eq!(worker.join().unwrap(), 8);
    }
    #[test]
    fn wrong_certificate_denied() {
        let (_, _, addr, worker) = fixture(8, 1);
        let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let wrong = PeerSource::new(addr, "localhost", other.cert.der().clone(), token(7)).unwrap();
        assert!(wrong.fetch(&chunk(b"boot")).is_err());
        assert_eq!(worker.join().unwrap(), 8);
    }
    #[test]
    fn upload_budget_is_enforced() {
        let (source, _, _, worker) = fixture(5, 2);
        assert_eq!(source.fetch(&chunk(b"boot")).unwrap(), b"boot");
        assert!(source.fetch(&chunk(b"boot")).is_err());
        assert_eq!(worker.join().unwrap(), 1);
    }
    #[test]
    fn overlay_range_is_explicit_and_bounded() {
        for ip in ["100.64.0.1", "100.127.255.254"] {
            assert!(overlay_ip(ip.parse().unwrap()));
            assert!(!endpoint_ok(format!("{ip}:443").parse().unwrap()));
        }
        for ip in ["100.63.0.1", "100.128.0.1", "8.8.8.8", "0.0.0.0", "127.0.0.1", "::1"] {
            assert!(!overlay_ip(ip.parse().unwrap()));
        }
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap().cert.der().clone();
        assert!(PeerSource::new_overlay("100.64.0.2:7443".parse().unwrap(), "localhost", cert.clone(), token(7)).is_ok());
        assert!(PeerSource::new_overlay("8.8.8.8:7443".parse().unwrap(), "localhost", cert, token(7)).is_err());
    }
    #[test]
    fn invalid_address_and_zero_token_rejected() {
        assert!(!endpoint_ok("8.8.8.8:443".parse().unwrap()));
        assert!(!endpoint_ok("0.0.0.0:443".parse().unwrap()));
        assert!(!endpoint_ok("127.0.0.1:0".parse().unwrap()));
        assert!(endpoint_ok("192.168.0.2:443".parse().unwrap()));
        assert!(ShareToken::new([0; 32]).is_err());
    }
    #[test]
    fn unavailable_peer_falls_back_to_alternate_source() {
        struct Alternate;
        impl ChunkSource for Alternate {
            fn fetch(&self, _: &Chunk) -> Result<Vec<u8>, DeliveryError> { Ok(b"boot".to_vec()) }
        }
        let (_, root, addr, worker) = fixture(8, 2);
        let wrong = PeerSource::new(addr, "localhost", root, token(9)).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let result = deliver(&manifest(chunk(b"boot")), &Cache::open(temp.path()).unwrap(), &[&wrong, &Alternate], Selection::Startup, 4).unwrap();
        assert_eq!(result.stored_bytes, 4);
        assert_eq!(worker.join().unwrap(), 8);
    }
}
