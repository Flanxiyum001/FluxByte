//! Experimental single-pair loopback relay foundation. No public listener,
//! discovery, routing, credentials, persistence, or arbitrary destinations.
//! The caller supplies the already-bound listeners and end-to-end protocol.
//! This transport is NOT an authorization boundary or production NAT service.
use std::{io::{self,Read,Write},net::{Shutdown,TcpListener,TcpStream},
    sync::atomic::{AtomicU64,Ordering},thread,time::{Duration,Instant}};

const MAX_WIRE_BYTES:u64=64*1024*1024;
const MAX_SESSION:Duration=Duration::from_secs(60);
const POLL:Duration=Duration::from_millis(100);
const MAX_REJECTED:u32=16;
const BUFFER:usize=16*1024;

#[derive(Debug,PartialEq,Eq)]
pub struct RelayReport {
    /// Both directions, including TLS and protocol overhead.
    pub forwarded_wire_bytes:u64,
}
fn invalid(message:&str)->io::Error {io::Error::new(io::ErrorKind::InvalidInput,message)}
fn cancelled()->io::Error {io::Error::new(io::ErrorKind::Interrupted,"relay stopped")}
fn remaining(deadline:Instant,stop:&(dyn Fn()->bool+Sync))->io::Result<Duration>{
    if stop(){return Err(cancelled());}
    deadline.checked_duration_since(Instant::now()).filter(|d|!d.is_zero())
        .ok_or_else(||io::Error::new(io::ErrorKind::TimedOut,"relay deadline"))
}
fn accept(listener:&TcpListener,deadline:Instant,stop:&(dyn Fn()->bool+Sync))->io::Result<TcpStream>{
    let mut rejected=0;
    loop {
        let wait=remaining(deadline,stop)?;
        match listener.accept(){
            Ok((stream,addr)) if addr.ip().is_loopback()=>{
                stream.set_nonblocking(false)?;
                return Ok(stream);
            }
            Ok((_stream,_))=>{
                rejected+=1;
                if rejected>=MAX_REJECTED{return Err(io::Error::new(io::ErrorKind::PermissionDenied,"relay recipient denied"));}
            }
            Err(e) if e.kind()==io::ErrorKind::WouldBlock=>thread::sleep(POLL.min(wait)),
            Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
            Err(e)=>return Err(e),
        }
    }
}
fn charge(budget:&AtomicU64,n:u64)->io::Result<()>{
    budget.fetch_update(Ordering::AcqRel,Ordering::Acquire,|left|left.checked_sub(n))
        .map(|_|()).map_err(|_|io::Error::other("relay wire allowance exhausted"))
}
fn pump(mut input:TcpStream,mut output:TcpStream,budget:&AtomicU64,deadline:Instant,
    stop:&(dyn Fn()->bool+Sync))->io::Result<()>{
    let mut buf=[0u8;BUFFER];
    let result=(||{
        loop {
            input.set_read_timeout(Some(remaining(deadline,stop)?.min(POLL)))?;
            let n=match input.read(&mut buf){
                Ok(0)=>{output.shutdown(Shutdown::Write)?;return Ok(());}
                Ok(n)=>n,
                Err(e) if matches!(e.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::TimedOut|io::ErrorKind::Interrupted)=>continue,
                Err(e)=>return Err(e),
            };
            charge(budget,n as u64)?;
            let mut written=0;
            while written<n{
                output.set_write_timeout(Some(remaining(deadline,stop)?.min(POLL)))?;
                match output.write(&buf[written..n]){
                    Ok(0)=>return Err(io::Error::new(io::ErrorKind::WriteZero,"relay write")),
                    Ok(n)=>written+=n,
                    Err(e) if matches!(e.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::TimedOut|io::ErrorKind::Interrupted)=>continue,
                    Err(e)=>return Err(e),
                }
            }
        }
    })();
    if result.is_err(){
        let _=input.shutdown(Shutdown::Both);
        let _=output.shutdown(Shutdown::Both);
    }
    result
}
/// Pair one connection on each distinct loopback-only listener, then forward
/// opaque bytes in both directions. Both participants initiate outbound TCP.
/// A single absolute deadline covers acceptance and forwarding; both
/// directions share one atomic wire-byte allowance. No public networking.
/// End-to-end authentication and encryption are the caller's responsibility.
pub fn relay_once(left:TcpListener,right:TcpListener,max_wire_bytes:u64,timeout:Duration,
    stop:&(dyn Fn()->bool+Sync))->io::Result<RelayReport>{
    let a=left.local_addr()?;let b=right.local_addr()?;
    if !a.ip().is_loopback()||!b.ip().is_loopback()||a==b
        ||max_wire_bytes==0||max_wire_bytes>MAX_WIRE_BYTES||timeout.is_zero()||timeout>MAX_SESSION{
        return Err(invalid("relay requires distinct loopback endpoints and bounded session"));
    }
    left.set_nonblocking(true)?;right.set_nonblocking(true)?;
    let deadline=Instant::now()+timeout;
    let a=accept(&left,deadline,stop)?;
    let b=accept(&right,deadline,stop)?;
    // Close listeners immediately: there is no queue or second pairing.
    drop(left);drop(right);
    let budget=AtomicU64::new(max_wire_bytes);
    let a_read=a.try_clone()?;let b_write=b.try_clone()?;
    thread::scope(|scope|->io::Result<()>{
        let worker=scope.spawn(||pump(a_read,b_write,&budget,deadline,stop));
        let second=pump(b,a,&budget,deadline,stop);
        let first=worker.join().map_err(|_|io::Error::other("relay worker failed"))?;
        first?;second
    })?;
    Ok(RelayReport{forwarded_wire_bytes:max_wire_bytes-budget.load(Ordering::Acquire)})
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::sync::{Arc,atomic::AtomicBool};
    fn listeners()->(TcpListener,TcpListener){
        (TcpListener::bind("127.0.0.1:0").unwrap(),TcpListener::bind("127.0.0.1:0").unwrap())
    }
    #[test]
    fn pairs_two_outbound_connections_and_accounts_both_directions(){
        let (a,b)=listeners();
        let addr_a=a.local_addr().unwrap();let addr_b=b.local_addr().unwrap();
        let relay=thread::spawn(move||relay_once(a,b,32,Duration::from_secs(5),&||false));
        let mut left=TcpStream::connect(addr_a).unwrap();
        let mut right=TcpStream::connect(addr_b).unwrap();
        for stream in [&left,&right]{stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();}
        left.write_all(b"hello").unwrap();let mut out=[0;5];right.read_exact(&mut out).unwrap();assert_eq!(&out,b"hello");
        right.write_all(b"world").unwrap();left.read_exact(&mut out).unwrap();assert_eq!(&out,b"world");
        left.shutdown(Shutdown::Write).unwrap();right.shutdown(Shutdown::Write).unwrap();
        assert_eq!(relay.join().unwrap().unwrap().forwarded_wire_bytes,10);
    }
    #[test]
    fn wire_quota_cannot_be_overspent(){
        let (a,b)=listeners();
        let addr_a=a.local_addr().unwrap();let addr_b=b.local_addr().unwrap();
        let relay=thread::spawn(move||relay_once(a,b,3,Duration::from_secs(5),&||false));
        let mut left=TcpStream::connect(addr_a).unwrap();let mut right=TcpStream::connect(addr_b).unwrap();
        right.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        left.write_all(b"oversize").unwrap();left.shutdown(Shutdown::Write).unwrap();
        let mut received=Vec::new();let _=right.read_to_end(&mut received);
        assert!(received.len()<=3);
        assert!(relay.join().unwrap().is_err());
    }
    #[test]
    fn idle_timeout_and_cancel_and_nonloopback_rejection(){
        let (a,b)=listeners();
        assert_eq!(relay_once(a,b,16,Duration::from_millis(100),&||false).unwrap_err().kind(),io::ErrorKind::TimedOut);
        let (a,b)=listeners();let flag=Arc::new(AtomicBool::new(false));let signal=flag.clone();
        let worker=thread::spawn(move||relay_once(a,b,16,Duration::from_secs(5),&||signal.load(Ordering::Acquire)));
        flag.store(true,Ordering::Release);
        assert_eq!(worker.join().unwrap().unwrap_err().kind(),io::ErrorKind::Interrupted);
        let a=TcpListener::bind("0.0.0.0:0").unwrap();let (_,b)=listeners();
        assert_eq!(relay_once(a,b,16,Duration::from_secs(1),&||false).unwrap_err().kind(),io::ErrorKind::InvalidInput);
    }
}
