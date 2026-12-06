//! Optional Windows mount command. No automatic mounts or external game launch.
#![forbid(unsafe_code)]
#[cfg(target_os="windows")]
mod windows {
    use ed25519_dalek::{Signature,SigningKey,Signer,VerifyingKey};
    use fluxbyte::{Chunk,Manifest,VerifiedManifest,MAX_MANIFEST};
    use fluxbyte::policy::Approval;
    use fluxbyte::delivery::{Cache,ChunkSource,DeliveryError,HttpsSource};
    use fluxbyte::parallel::{Source,DEFAULT_WORKERS};
    use fluxbyte::vfs::{FileEntry,FileIndex,Vfs};
    use std::{collections::HashMap,fs::File,io::{self,Read},path::Path};

    const USAGE:&str="fluxbyte-winfsp demo DRIVE ACCOUNT_SID | mount MANIFEST SIG_HEX PUBKEY_HEX PACKAGE MIN_VERSION CACHE INDEX_HASH DRIVE ACCOUNT_SID MAX_MISSING_BYTES [--prepare-startup] [HTTPS_ORIGIN ...]";
    fn decode<const N:usize>(s:&str)->Result<[u8;N],io::Error>{
        let invalid=||io::Error::new(io::ErrorKind::InvalidInput,"invalid hex");
        if s.len()!=N*2||!s.is_ascii(){return Err(invalid());}
        let mut bytes=[0;N];
        for (i,b) in bytes.iter_mut().enumerate(){*b=u8::from_str_radix(&s[i*2..i*2+2],16).map_err(|_|invalid())?;}
        Ok(bytes)
    }
    struct Demo(HashMap<String,Vec<u8>>);
    impl ChunkSource for Demo{
        fn fetch(&self,c:&Chunk)->Result<Vec<u8>,DeliveryError>{
            println!("Synthetic source fetching {} bytes",c.size);
            self.0.get(&c.hash).cloned().ok_or(DeliveryError::Response)
        }
    }
    fn demo(drive:&str,sid:&str)->Result<(),Box<dyn std::error::Error>>{
        let text=b"Hello from FluxByte!\n".to_vec();
        let large=vec![b'X';4*1024*1024];
        let a=blake3::hash(&text).to_hex().to_string();
        let b=blake3::hash(&large).to_hex().to_string();
        let index=serde_json::to_vec(&FileIndex{schema:1,files:vec![
            FileEntry{path:"assets/hello.txt".into(),chunks:vec![a.clone()]},
            FileEntry{path:"assets/deferred.bin".into(),chunks:vec![b.clone()]},
        ]})?;
        let h=blake3::hash(&index).to_hex().to_string();
        let data:HashMap<_,_>=[(a,text),(b,large),(h.clone(),index)].into_iter().collect();
        let chunks=data.iter().map(|(hash,bytes)|Chunk{hash:hash.clone(),size:bytes.len() as u32,startup:hash==&h}).collect();
        let bytes=serde_json::to_vec(&Manifest{schema:1,package:"vfs-demo".into(),version:1,chunks})?;
        // Public fixture signing key is restricted to synthetic local demo.
        let key=SigningKey::from_bytes(&[42;32]);
        let mut msg=b"fluxbyte-manifest-v1\0".to_vec();msg.extend_from_slice(&bytes);
        let manifest=VerifiedManifest::verify(&bytes,&key.sign(&msg),&key.verifying_key(),"vfs-demo",1)?;
        let tmp=tempfile::tempdir()?;
        let vfs=Vfs::open(&manifest,Cache::open(tmp.path())?,vec![Box::new(Demo(data))],&h,manifest.total_bytes(),1)?;
        println!("Mounting synthetic assets; only the file index is cached.");
        fluxbyte::windows_winfsp::mount(vfs,drive,sid)?;
        Ok(())
    }
    pub fn run()->Result<(),Box<dyn std::error::Error>>{
        let a:Vec<String>=std::env::args().skip(1).collect();
        if a.len()==3&&a[0]=="demo"{return demo(&a[1],&a[2]);}
        if a.len()<11||a.len()>28||a[0]!="mount"{return Err(USAGE.into());}
        let mut bytes=Vec::new();
        File::open(&a[1])?.take(MAX_MANIFEST as u64+1).read_to_end(&mut bytes)?;
        let publisher_key=VerifyingKey::from_bytes(&decode::<32>(&a[3])?)?;
        let manifest=VerifiedManifest::verify(&bytes,&Signature::from_bytes(&decode::<64>(&a[2])?),
            &publisher_key,&a[4],a[5].parse()?)?;
        let approval=Approval::load()?;
        approval.authorize(&manifest,&bytes,&publisher_key,"mount-windows",Path::new(&a[6]),a[10].parse()?)?;
        approval.mount(&a[7],&a[8],true)?;
        let prepare=a.get(11).map(String::as_str)==Some("--prepare-startup");
        let origin_start=if prepare {12} else {11};
        for origin in &a[origin_start..] { approval.origin(origin)?; }
        let _lease=approval.cache_session(Path::new(&a[6]), a[10].parse()?)?;
        let cache=Cache::open(Path::new(&a[6]))?;
        let sources:Vec<Source>=a[origin_start..].iter().map(|s|HttpsSource::new(s).map(|x|Box::new(x) as Source)).collect::<Result<_,_>>()?;
        let live=approval.live_guard(&manifest).into_owned();
        let mut vfs=Vfs::open_observed(&manifest,cache,sources,&a[7],a[10].parse()?,DEFAULT_WORKERS,
            std::sync::Arc::new(move||live.stopped()))?;
        if prepare {
            let allowance=vfs.remaining_bytes();
            let stored=vfs.prepare_startup(allowance)?;
            println!("Startup assets prepared: {stored} new bytes; {} bytes remaining",vfs.remaining_bytes());
        }
        fluxbyte::windows_winfsp::mount(vfs,&a[8],&a[9])?;
        Ok(())
    }
}
#[cfg(target_os="windows")]
fn main(){if let Err(e)=windows::run(){eprintln!("FluxByte VFS: {e}");std::process::exit(1);}}
#[cfg(not(target_os="windows"))]
fn main(){eprintln!("Windows WinFsp adapter is unavailable on this platform.");std::process::exit(1);}
