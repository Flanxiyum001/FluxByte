//! Explicit offline authority operator CLI. Never run with signing keys
//! on a public-facing directory host.
#![forbid(unsafe_code)]
use ed25519_dalek::{Signature,VerifyingKey};
use fluxbyte::policy::publish_directory;
use std::{io,path::Path};
const USAGE:&str="fluxbyte-directory-publish MANIFEST MANIFEST_SIG_HEX PUBLISHER_KEY_HEX PACKAGE MIN_VERSION FETCH_APPROVAL SERVE_APPROVAL REGISTRY REGISTRY_SIG_RAW AUTHORITY_SEED_RAW AUTHORITY_PUBLIC_HEX_FILE STATE_DIR SEQUENCE";
fn decode<const N:usize>(s:&str)->Result<[u8;N],io::Error>{
    let invalid=||io::Error::new(io::ErrorKind::InvalidInput,"invalid public key or signature hex");
    if s.len()!=N*2||!s.is_ascii(){return Err(invalid());}
    let mut out=[0;N];
    for (i,b) in out.iter_mut().enumerate(){*b=u8::from_str_radix(&s[i*2..i*2+2],16).map_err(|_|invalid())?;}
    Ok(out)
}
fn run()->Result<(),Box<dyn std::error::Error>>{
    let a:Vec<String>=std::env::args().skip(1).collect();
    if a.len()!=13{return Err(USAGE.into());}
    let sig=Signature::from_bytes(&decode::<64>(&a[1])?);
    let publisher=VerifyingKey::from_bytes(&decode::<32>(&a[2])?)?;
    publish_directory(Path::new(&a[0]),&sig,&publisher,&a[3],a[4].parse()?,
        Path::new(&a[5]),Path::new(&a[6]),Path::new(&a[7]),Path::new(&a[8]),Path::new(&a[9]),
        Path::new(&a[10]),Path::new(&a[11]),a[12].parse()?)?;
    println!("Signed directory written to the private publisher state directory.");
    Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("FluxByte directory publisher: {e}");std::process::exit(1);}}
