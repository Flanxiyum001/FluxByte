//! Shared application-payload pacing for approved downloads. This is not
//! an OS traffic shaper: TLS/TCP overhead and socket buffering are excluded.
use std::{io::{self,Read},sync::Mutex,thread,time::{Duration,Instant}};
use crate::delivery::DeliveryError;

const QUANTUM:usize=16*1024;
const MIN_KIB:u64=256;
const MAX_KIB:u64=1024*1024;
const POLL:Duration=Duration::from_millis(50);

/// One limiter shared across every network source and retry in a session.
pub struct PayloadRate {
    bytes_per_second:u64,
    next:Mutex<Instant>,
}
impl PayloadRate {
    pub fn new(kib_per_second:u64)->Result<Self,DeliveryError>{
        if !(MIN_KIB..=MAX_KIB).contains(&kib_per_second){return Err(DeliveryError::RateLimit);}
        Ok(Self{bytes_per_second:kib_per_second*1024,next:Mutex::new(Instant::now())})
    }
    /// Local operator preference. Unset means no cap; malformed values fail
    /// closed rather than silently starting an unlimited download.
    pub fn from_env()->Result<Option<Self>,DeliveryError>{
        match std::env::var_os("FLUXBYTE_DOWNLOAD_RATE_KIB"){
            None=>Ok(None),
            Some(value)=>Ok(Some(Self::new(value.to_str().ok_or(DeliveryError::RateLimit)?
                .parse().map_err(|_|DeliveryError::RateLimit)?)?)),
        }
    }
    fn reserve(&self,n:usize,now:Instant)->io::Result<Instant>{
        if n==0||n>QUANTUM{return Err(io::Error::new(io::ErrorKind::InvalidInput,"payload quantum"));}
        let nanos=(n as u64*1_000_000_000).div_ceil(self.bytes_per_second);
        let mut next=self.next.lock().map_err(|_|io::Error::other("payload limiter unavailable"))?;
        let finish=(*next).max(now).checked_add(Duration::from_nanos(nanos))
            .ok_or_else(||io::Error::other("payload limiter overflow"))?;
        *next=finish;
        Ok(finish)
    }
    fn wait(&self,n:usize,stop:&dyn Fn()->bool)->io::Result<()>{
        if stop(){return Err(io::Error::other("payload read cancelled"));}
        let finish=self.reserve(n,Instant::now())?;
        loop{
            if stop(){return Err(io::Error::other("payload read cancelled"));}
            match finish.checked_duration_since(Instant::now()){
                Some(left) if !left.is_zero()=>thread::sleep(left.min(POLL)),
                _=>return Ok(()),
            }
        }
    }
}

/// Charges before a bounded read, even if it fails or returns fewer bytes.
/// No refunds or idle burst credit. Existing source deadlines still apply.
pub(crate) struct PacedReader<'a,R>{
    inner:R,
    rate:&'a PayloadRate,
    stop:&'a dyn Fn()->bool,
}
impl<'a,R> PacedReader<'a,R>{
    pub(crate) fn new(inner:R,rate:&'a PayloadRate,stop:&'a dyn Fn()->bool)->Self{Self{inner,rate,stop}}
}
impl<R:Read> Read for PacedReader<'_,R>{
    fn read(&mut self,buf:&mut [u8])->io::Result<usize>{
        let n=buf.len().min(QUANTUM);
        if n==0{return Ok(0);}
        self.rate.wait(n,self.stop)?;
        self.inner.read(&mut buf[..n])
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::sync::atomic::{AtomicBool,Ordering};
    #[test]
    fn reservations_share_one_timeline_and_never_accumulate_credit(){
        let rate=PayloadRate::new(256).unwrap();
        let now=Instant::now();
        let first=rate.reserve(QUANTUM,now).unwrap();
        let second=rate.reserve(QUANTUM,now).unwrap();
        assert_eq!(second.duration_since(first),Duration::from_micros(62_500));
        let later=second+Duration::from_secs(1);
        assert_eq!(rate.reserve(QUANTUM,later).unwrap().duration_since(later),Duration::from_micros(62_500));
        assert!(PayloadRate::new(0).is_err());
        assert!(PayloadRate::new(MAX_KIB+1).is_err());
    }
    #[test]
    fn parallel_readers_share_rate_and_cancellation_denies_read(){
        let rate=PayloadRate::new(256).unwrap();
        let start=Instant::now();
        thread::scope(|scope|{
            for _ in 0..2 {
                let rate=&rate;
                scope.spawn(move||{
                    let mut output=[0;QUANTUM];
                    let data=[7;QUANTUM];
                    let mut reader=PacedReader::new(data.as_slice(),rate,&||false);
                    reader.read_exact(&mut output).unwrap();
                    assert_eq!(output,data);
                });
            }
        });
        assert!(start.elapsed()>=Duration::from_millis(125));
        let flag=AtomicBool::new(true);
        let stop=||flag.load(Ordering::Acquire);
        let mut reader=PacedReader::new(b"secret".as_slice(),&rate,&stop);
        let mut out=[0;6];
        assert!(reader.read(&mut out).is_err());
        assert_eq!(out,[0;6]);
    }
}
