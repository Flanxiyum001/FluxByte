//! Explicit, operator-provisioned multi-peer directory transfer.
#![forbid(unsafe_code)]
use ed25519_dalek::{Signature,VerifyingKey};
use fluxbyte::{VerifiedManifest,MAX_MANIFEST,delivery::Selection,policy::{DirectoryGroupConfig,deliver_directory_group}};
use std::{fs,io::{self,Read},path::Path};
fn decode<const N:usize>(s:&str)->Result<[u8;N],io::Error>{
    let bad=||io::Error::new(io::ErrorKind::InvalidInput,"invalid signature or public key");
    if s.len()!=N*2||!s.is_ascii(){return Err(bad());}
    let mut bytes=[0;N];
    for (i,b) in bytes.iter_mut().enumerate(){*b=u8::from_str_radix(&s[2*i..2*i+2],16).map_err(|_|bad())?;}
    Ok(bytes)
}
fn run()->Result<(),Box<dyn std::error::Error>>{
    let a:Vec<String>=std::env::args().skip(1).collect();
    if a.len()!=9{return Err("fluxbyte-directory-fetch startup|all MANIFEST SIG_HEX PUBKEY_HEX PACKAGE MIN_VERSION CACHE MAX_MISSING_BYTES GROUP_CONFIG".into());}
    let selection=match a[0].as_str(){"startup"=>Selection::Startup,"all"=>Selection::All,_=>return Err("invalid selection".into())};
    let path=Path::new(&a[1]);
    if !path.is_absolute()||!fs::symlink_metadata(path)?.is_file(){return Err("expected absolute regular manifest".into());}
    let mut bytes=Vec::new();fs::File::open(path)?.take(MAX_MANIFEST as u64+1).read_to_end(&mut bytes)?;
    if bytes.len()>MAX_MANIFEST{return Err("manifest exceeds size limit".into());}
    let key=VerifyingKey::from_bytes(&decode::<32>(&a[3])?)?;
    let manifest=VerifiedManifest::verify(&bytes,&Signature::from_bytes(&decode::<64>(&a[2])?),&key,&a[4],a[5].parse()?)?;
    let cfg=DirectoryGroupConfig::load(Path::new(&a[8]))?;
    let report=deliver_directory_group(cfg,&manifest,&bytes,&key,Path::new(&a[6]),a[7].parse()?,selection)?;
    println!("Verified {} bytes; reused {} cache bytes; stored {} new bytes.",report.delivery.verified_bytes,report.delivery.cache_hit_bytes,report.delivery.stored_bytes);
    for (index,bytes) in report.source_bytes.iter().enumerate(){println!("Source {}: {} verified stored bytes",index+1,bytes);}
    Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("FluxByte directory fetch: {e}");std::process::exit(1);}}
