//! Opt-in, unauthenticated IPv4 LAN endpoint discovery.
//! A discovered endpoint is only a hint; never derive trust from UDP packets.
use std::collections::BTreeSet;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, UdpSocket};
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const DISCOVERY_PORT: u16 = 47771;
const MAGIC: &[u8; 4] = b"FBD1";
const PACKET_SIZE: usize = 32;
const QUERY: u8 = 1;
const REPLY: u8 = 2;
const SCAN_TIME: Duration = Duration::from_secs(2);
const POLL: Duration = Duration::from_millis(100);
const MAX_RESULTS: usize = 64;
const MAX_REPLIES_PER_SECOND: u32 = 16;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[derive(Clone, Copy, Debug)]
pub struct Lan {
    local: Ipv4Addr,
    network: u32,
    broadcast: u32,
}

impl Lan {
    /// Explicit interface address and actual subnet prefix. Limit discovery to
    /// RFC1918 IPv4 subnets /16–/30. Never infer a subnet from an unknown network.
    pub fn new(local: Ipv4Addr, prefix: u8) -> io::Result<Self> {
        if !local.is_private() || !(16..=30).contains(&prefix) {
            return Err(invalid("discovery requires private IPv4 and prefix 16–30"));
        }
        let mask = u32::MAX << (32 - prefix);
        let network = u32::from(local) & mask;
        let broadcast = network | !mask;
        let lan = Self { local, network, broadcast };
        if !lan.contains(local) || !Ipv4Addr::from(network).is_private()
            || !Ipv4Addr::from(broadcast).is_private() {
            return Err(invalid("invalid private subnet or host address"));
        }
        Ok(lan)
    }

    pub fn broadcast(&self) -> Ipv4Addr { Ipv4Addr::from(self.broadcast) }

    fn contains(&self, ip: Ipv4Addr) -> bool {
        let n = u32::from(ip);
        n > self.network && n < self.broadcast
    }

    fn accepts(&self, addr: SocketAddr) -> bool {
        matches!(addr, SocketAddr::V4(v) if v.port() != 0 && self.contains(*v.ip()))
    }
}

/// Fixed size: magic[4], type[1], nonce[16], TCP port[2], reserved zero[9].
/// A query has port zero. A reply is no larger than its query.
fn packet(kind: u8, nonce: [u8; 16], port: u16) -> [u8; PACKET_SIZE] {
    let mut b = [0; PACKET_SIZE];
    b[..4].copy_from_slice(MAGIC);
    b[4] = kind;
    b[5..21].copy_from_slice(&nonce);
    b[21..23].copy_from_slice(&port.to_be_bytes());
    b
}

fn parse(bytes: &[u8], kind: u8) -> Option<([u8; 16], u16)> {
    if bytes.len() != PACKET_SIZE || &bytes[..4] != MAGIC || bytes[4] != kind
        || bytes[23..].iter().any(|b| *b != 0) { return None; }
    let nonce: [u8; 16] = bytes[5..21].try_into().ok()?;
    let port = u16::from_be_bytes(bytes[21..23].try_into().ok()?);
    if (kind == QUERY && port != 0) || (kind == REPLY && port == 0) {
        return None;
    }
    Some((nonce, port))
}

fn candidate(lan: Lan, from: SocketAddr, bytes: &[u8], nonce: [u8; 16]) -> Option<SocketAddrV4> {
    if !lan.accepts(from) { return None; }
    let (received, port) = parse(bytes, REPLY)?;
    if received != nonce { return None; }
    match from {
        SocketAddr::V4(v) => Some(SocketAddrV4::new(*v.ip(), port)),
        _ => None,
    }
}

fn timed_out(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted)
}

/// Sends one directed-broadcast probe from the selected local interface.
/// Returns at most 64 untrusted endpoints, deduplicated and sorted. Does not
/// connect to peers, read files, expose package IDs, or accept trust material.
pub fn discover(lan: Lan) -> io::Result<Vec<SocketAddrV4>> {
    let socket = UdpSocket::bind(SocketAddrV4::new(lan.local, 0))?;
    socket.set_broadcast(true)?;
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| io::Error::other("OS randomness unavailable"))?;
    scan(&socket, lan, SocketAddrV4::new(lan.broadcast(), DISCOVERY_PORT), nonce, SCAN_TIME)
}

fn scan(socket: &UdpSocket, lan: Lan, destination: SocketAddrV4, nonce: [u8; 16], duration: Duration)
    -> io::Result<Vec<SocketAddrV4>>
{
    socket.set_write_timeout(Some(POLL))?;
    socket.send_to(&packet(QUERY, nonce, 0), destination)?;
    let end = Instant::now() + duration;
    let mut found = BTreeSet::new();
    // Full UDP datagram capacity: oversized input cannot be mistaken for a
    // truncated valid packet, including on Windows.
    let mut buf = [0u8; 65_536];
    while found.len() < MAX_RESULTS {
        let Some(remaining) = end.checked_duration_since(Instant::now()) else { break };
        if remaining.is_zero() { break; }
        socket.set_read_timeout(Some(remaining.min(POLL)))?;
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                if let Some(peer) = candidate(lan, from, &buf[..n], nonce) { found.insert(peer); }
            }
            Err(e) if timed_out(&e) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(found.into_iter().collect())
}

/// Foreground sharing-session discovery guard. Dropping it stops and joins
/// the responder. The caller must keep the selected TCP listener active for
/// the guard's lifetime. Discovery remains off unless explicitly started.
pub struct Advertiser {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Advertiser {
    pub fn start(lan: Lan, listener: &TcpListener) -> io::Result<Self> {
        let address = listener.local_addr()?;
        let SocketAddr::V4(address) = address else { return Err(invalid("IPv4 listener required")); };
        if *address.ip() != lan.local || address.port() == 0 {
            return Err(invalid("listener must bind the selected private interface"));
        }
        // Broadcast reception typically requires wildcard bind. Incoming
        // probes are subnet-filtered; replies use a separately bound interface.
        let receive = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, DISCOVERY_PORT))?;
        let reply = UdpSocket::bind((lan.local, 0))?;
        Self::spawn(lan, address.port(), receive, reply)
    }

    fn spawn(lan: Lan, port: u16, receive: UdpSocket, reply: UdpSocket) -> io::Result<Self> {
        if port == 0 { return Err(invalid("invalid advertised TCP port")); }
        receive.set_read_timeout(Some(POLL))?;
        reply.set_write_timeout(Some(POLL))?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let worker = thread::Builder::new().name("fluxbyte-discovery".into()).spawn(move || {
            let mut buf = [0u8; 65_536];
            let mut start = Instant::now();
            let mut sent = 0;
            while !flag.load(Ordering::Acquire) {
                if start.elapsed() >= Duration::from_secs(1) {
                    start = Instant::now();
                    sent = 0;
                }
                if sent >= MAX_REPLIES_PER_SECOND {
                    thread::sleep(POLL);
                    continue;
                }
                match receive.recv_from(&mut buf) {
                    Ok((n, from)) => {
                        if flag.load(Ordering::Acquire) { break; }
                        if lan.accepts(from) {
                            if let Some((nonce, _)) = parse(&buf[..n], QUERY) {
                                // Count attempts, including failed writes.
                                sent += 1;
                                let _ = reply.send_to(&packet(REPLY, nonce, port), from);
                            }
                        }
                    }
                    Err(e) if timed_out(&e) => continue,
                    Err(_) => break,
                }
            }
        })?;
        Ok(Self { stop, worker: Some(worker) })
    }
}

impl Drop for Advertiser {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() { let _ = worker.join(); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lan() -> Lan { Lan::new("192.168.2.10".parse().unwrap(), 24).unwrap() }
    fn loopback() -> Lan {
        // Test-only network. Production constructor rejects loopback.
        Lan { local: Ipv4Addr::LOCALHOST, network: u32::from(Ipv4Addr::new(127,0,0,0)),
            broadcast: u32::from(Ipv4Addr::new(127,0,0,255)) }
    }

    #[test]
    fn subnet_policy_rejects_public_network_and_nonhost_addresses() {
        assert_eq!(lan().broadcast(), Ipv4Addr::new(192,168,2,255));
        for addr in ["8.8.8.8", "127.0.0.1", "0.0.0.0", "192.168.2.0", "192.168.2.255"] {
            assert!(Lan::new(addr.parse().unwrap(), 24).is_err());
        }
        for prefix in [0, 15, 31, 32, 255] {
            assert!(Lan::new("192.168.2.10".parse().unwrap(), prefix).is_err());
        }
    }

    #[test]
    fn packet_rejects_unknown_type_reserved_bytes_and_invalid_ports() {
        let nonce = [7; 16];
        let query = packet(QUERY, nonce, 0);
        assert_eq!(parse(&query, QUERY), Some((nonce, 0)));
        assert!(parse(&query, REPLY).is_none());
        assert!(parse(&query[..31], QUERY).is_none());
        let mut long = query.to_vec(); long.push(0);
        assert!(parse(&long, QUERY).is_none());
        let mut reserved = query; reserved[31] = 1;
        assert!(parse(&reserved, QUERY).is_none());
        assert!(parse(&packet(QUERY, nonce, 9), QUERY).is_none());
        assert!(parse(&packet(REPLY, nonce, 0), REPLY).is_none());
    }

    #[test]
    fn candidates_use_actual_source_and_fresh_nonce() {
        let nonce = [1; 16];
        let reply = packet(REPLY, nonce, 7443);
        assert_eq!(candidate(lan(), "192.168.2.20:1234".parse().unwrap(), &reply, nonce),
            Some("192.168.2.20:7443".parse().unwrap()));
        for address in ["192.168.3.20:1234", "8.8.8.8:1234", "192.168.2.255:1234", "[::1]:1234"] {
            assert!(candidate(lan(), address.parse().unwrap(), &reply, nonce).is_none());
        }
        assert!(candidate(lan(), "192.168.2.20:1234".parse().unwrap(), &reply, [2;16]).is_none());
    }

    #[test]
    fn loopback_udp_discovery_and_shutdown() {
        let receive = UdpSocket::bind("127.0.0.1:0").unwrap();
        let destination = match receive.local_addr().unwrap() { SocketAddr::V4(v) => v, _ => unreachable!() };
        let reply = UdpSocket::bind("127.0.0.1:0").unwrap();
        let ad = Advertiser::spawn(loopback(), 7443, receive, reply).unwrap();
        let scanner = UdpSocket::bind("127.0.0.1:0").unwrap();
        let found = scan(&scanner, loopback(), destination, [3;16], Duration::from_secs(1)).unwrap();
        assert_eq!(found, vec!["127.0.0.1:7443".parse::<SocketAddrV4>().unwrap()]);
        drop(ad);
        // Guard has joined the worker and released the original UDP port.
        assert!(UdpSocket::bind(destination).is_ok());
    }

    #[test]
    fn duplicate_responses_are_deduplicated() {
        let responder = UdpSocket::bind("127.0.0.1:0").unwrap();
        responder.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let dest = match responder.local_addr().unwrap() { SocketAddr::V4(v) => v, _ => unreachable!() };
        let worker = thread::spawn(move || {
            let mut buf = [0; PACKET_SIZE];
            let (n, sender) = responder.recv_from(&mut buf).unwrap();
            let (nonce, _) = parse(&buf[..n], QUERY).unwrap();
            for _ in 0..3 { responder.send_to(&packet(REPLY, nonce, 7443), sender).unwrap(); }
        });
        let scanner = UdpSocket::bind("127.0.0.1:0").unwrap();
        let found = scan(&scanner, loopback(), dest, [4;16], Duration::from_secs(1)).unwrap();
        worker.join().unwrap();
        assert_eq!(found.len(), 1);
    }

    #[test]
    fn advertisement_requires_matching_listener_interface() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(Advertiser::start(lan(), &listener).is_err());
    }
}
