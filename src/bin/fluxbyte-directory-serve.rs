//! Local experimental mTLS directory server. No public deployment mode.
#![forbid(unsafe_code)]
use fluxbyte::policy::{serve_directory,DirectoryServiceConfig};
use std::path::Path;
fn run()->Result<(),Box<dyn std::error::Error>>{
    let args:Vec<String>=std::env::args().skip(1).collect();
    if args.len()!=1{return Err("fluxbyte-directory-serve ABSOLUTE_CONFIG_PATH".into());}
    let config=DirectoryServiceConfig::load(Path::new(&args[0]))?;
    serve_directory(config)?;
    println!("Bounded local directory service ended.");
    Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("FluxByte directory service: {e}");std::process::exit(1);}}
