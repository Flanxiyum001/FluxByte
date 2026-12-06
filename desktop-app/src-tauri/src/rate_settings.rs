//! Persistent local desktop download preferences. The WebView can only choose
//! a rate at or below the trusted launch-environment ceiling.
use fluxbyte::bandwidth::PayloadRate;
use serde::{Deserialize,Serialize};
use std::{ffi::OsStr,fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf}};

#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize)]
pub struct RateSettings{
    pub operator_limit_kib:Option<u64>,
    pub selected_kib:Option<u64>,
    pub effective_kib:Option<u64>,
}
impl RateSettings{
    pub fn from_operator(value:Option<&OsStr>)->Result<Self,String>{
        let cap=match value{
            None=>None,
            Some(raw)=>{
                let number=raw.to_str().and_then(|s|s.parse::<u64>().ok()).ok_or("Invalid operator download rate")?;
                PayloadRate::new(number).map_err(|e|e.to_string())?;
                Some(number)
            }
        };
        Ok(Self{operator_limit_kib:cap,selected_kib:None,effective_kib:cap})
    }
    pub fn select(&mut self,rate:Option<u64>)->Result<(),String>{
        if let Some(n)=rate{
            PayloadRate::new(n).map_err(|e|e.to_string())?;
            if self.operator_limit_kib.is_some_and(|cap|n>cap){
                return Err("Rate exceeds the operator's ceiling".into());
            }
        }
        self.selected_kib=rate;
        self.effective_kib=rate.or(self.operator_limit_kib);
        Ok(())
    }
}
const MAX_FILE:u64=1024;
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct SavedRate{schema:u32,selected_kib:Option<u64>}
/// Stores only a user preference; operator authority is always from the
/// current launch environment. An exclusive OS lock spans the app lifetime.
pub struct Store{
    path:PathBuf,
    settings:RateSettings,
    _lock:File,
}
fn regular_or_missing(path:&Path)->Result<bool,String>{
    match fs::symlink_metadata(path){
        Ok(m) if m.is_file()=>Ok(true),
        Ok(_)=>Err("Download preferences require regular files".into()),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),
        Err(e)=>Err(e.to_string()),
    }
}
impl Store{
    pub fn open(dir:&Path,operator:Option<&OsStr>)->Result<Self,String>{
        let mut settings=RateSettings::from_operator(operator)?;
        fs::create_dir_all(dir).map_err(|e|e.to_string())?;
        if !dir.is_absolute()||!fs::symlink_metadata(dir).map_err(|e|e.to_string())?.is_dir(){
            return Err("Download settings directory unavailable".into());
        }
        let lock_path=dir.join("download-rate.lock");
        regular_or_missing(&lock_path)?;
        let lock=OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .open(lock_path).map_err(|e|e.to_string())?;
        lock.try_lock().map_err(|_|"Download preferences are locked by another instance".to_string())?;
        let path=dir.join("download-rate.json");
        if regular_or_missing(&path)?{
            let mut bytes=Vec::new();
            File::open(&path).map_err(|e|e.to_string())?.take(MAX_FILE+1)
                .read_to_end(&mut bytes).map_err(|e|e.to_string())?;
            if bytes.len() as u64>MAX_FILE{return Err("Download preferences exceed size limit; file preserved".into());}
            let saved:SavedRate=serde_json::from_slice(&bytes).map_err(|_|"Invalid download preferences; file preserved".to_string())?;
            if saved.schema!=1{return Err("Unsupported download preferences; file preserved".into());}
            if let Some(n)=saved.selected_kib{
                PayloadRate::new(n).map_err(|_|"Invalid saved download rate; file preserved".to_string())?;
            }
            settings.selected_kib=saved.selected_kib;
            settings.effective_kib=match (saved.selected_kib,settings.operator_limit_kib){
                (Some(n),Some(cap))=>Some(n.min(cap)),
                (n,cap)=>n.or(cap),
            };
        }
        Ok(Self{path,settings,_lock:lock})
    }
    pub fn settings(&self)->RateSettings{self.settings}
    pub fn select(&mut self,rate:Option<u64>)->Result<RateSettings,String>{
        let mut next=self.settings;
        next.select(rate)?;
        let bytes=serde_json::to_vec(&SavedRate{schema:1,selected_kib:next.selected_kib}).map_err(|e|e.to_string())?;
        if bytes.len() as u64>MAX_FILE{return Err("Download preferences exceed size limit".into());}
        regular_or_missing(&self.path)?;
        let dir=self.path.parent().ok_or("Download settings directory unavailable")?;
        let mut tmp=tempfile::NamedTempFile::new_in(dir).map_err(|e|e.to_string())?;
        tmp.write_all(&bytes).map_err(|e|e.to_string())?;
        tmp.as_file().sync_all().map_err(|e|e.to_string())?;
        tmp.persist(&self.path).map_err(|e|e.to_string())?;
        self.settings=next;
        #[cfg(unix)]
        let _=File::open(dir).and_then(|f|f.sync_all());
        Ok(next)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn persistence_reopen_lock_and_lowered_operator_limit(){
        let tmp=tempfile::tempdir().unwrap();
        let mut store=Store::open(tmp.path(),Some(OsStr::new("4096"))).unwrap();
        assert_eq!(store.select(Some(2048)).unwrap().effective_kib,Some(2048));
        assert!(Store::open(tmp.path(),None).is_err());
        drop(store);
        let mut store=Store::open(tmp.path(),Some(OsStr::new("1024"))).unwrap();
        assert_eq!(store.settings().selected_kib,Some(2048));
        assert_eq!(store.settings().effective_kib,Some(1024));
        assert!(store.select(Some(2048)).is_err());
        assert_eq!(store.select(None).unwrap().effective_kib,Some(1024));
        drop(store);
        assert_eq!(Store::open(tmp.path(),None).unwrap().settings().effective_kib,None);
    }
    #[test]
    fn malformed_preferences_and_failed_writes_never_silently_remove_limit(){
        let tmp=tempfile::tempdir().unwrap();
        let path=tmp.path().join("download-rate.json");
        for bad in [b"invalid".as_slice(),br#"{"schema":2,"selected_kib":2048}"#,br#"{"schema":1,"selected_kib":0}"#,br#"{"schema":1,"selected_kib":null,"operator_limit_kib":null}"#]{
            fs::write(&path,bad).unwrap();
            assert!(Store::open(tmp.path(),None).is_err());
            assert_eq!(fs::read(&path).unwrap(),bad);
        }
        fs::remove_file(&path).unwrap();
        let mut store=Store::open(tmp.path(),None).unwrap();
        store.select(Some(2048)).unwrap();
        fs::remove_file(&path).unwrap();fs::create_dir(&path).unwrap();
        assert!(store.select(None).is_err());
        assert_eq!(store.settings().effective_kib,Some(2048));
    }
    #[test]
    fn operator_ceiling_cannot_be_overridden_or_cleared(){
        let mut s=RateSettings::from_operator(Some(OsStr::new("2048"))).unwrap();
        assert_eq!(s.effective_kib,Some(2048));
        s.select(Some(512)).unwrap();
        assert_eq!(s.effective_kib,Some(512));
        let before=s;
        assert!(s.select(Some(4096)).is_err());
        assert!(s.select(Some(0)).is_err());
        assert_eq!(s,before);
        s.select(None).unwrap();
        assert_eq!(s.effective_kib,Some(2048));
        assert_eq!(s.selected_kib,None);
    }
    #[test]
    fn invalid_operator_setting_fails_closed_and_unset_allows_local_choice(){
        for raw in ["","0","garbage","255","1048577"]{
            assert!(RateSettings::from_operator(Some(OsStr::new(raw))).is_err());
        }
        let mut s=RateSettings::from_operator(None).unwrap();
        assert_eq!(s.effective_kib,None);
        s.select(Some(2048)).unwrap();
        assert_eq!(s.effective_kib,Some(2048));
        s.select(None).unwrap();
        assert_eq!(s.effective_kib,None);
    }
}
