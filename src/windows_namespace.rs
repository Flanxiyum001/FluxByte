//! Windows-safe namespace policy, tested on every platform.
use crate::vfs::{Vfs, VfsError, NodeInfo, ROOT};
use std::collections::BTreeMap;

pub struct WindowsNamespace {
    children: BTreeMap<u64, BTreeMap<String,(String,NodeInfo)>>,
    total: u64,
}

fn component(name: &str) -> bool {
    if name.is_empty() || name.len()>128 || name.ends_with('.') || name == "." || name == ".."
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b,b'.'|b'_'|b'-')) {
        return false;
    }
    let base=name.split('.').next().unwrap_or("").to_ascii_uppercase();
    !matches!(base.as_str(),"CON"|"PRN"|"AUX"|"NUL"|"CLOCK$")
        && !(base.len()==4 && (base.starts_with("COM")||base.starts_with("LPT"))
            && base.as_bytes()[3].is_ascii_digit())
}

impl WindowsNamespace {
    pub fn build(vfs:&Vfs)->Result<Self,VfsError>{
        let mut ns=Self{children:BTreeMap::new(),total:0};
        let mut todo=vec![ROOT];
        while let Some(parent)=todo.pop(){
            let mut entries=BTreeMap::new();
            for (name,info) in vfs.children(parent)? {
                if !component(&name){return Err(VfsError::Index("invalid Windows component"));}
                if entries.insert(name.to_ascii_lowercase(),(name,info)).is_some(){
                    return Err(VfsError::Index("Windows case-fold collision"));
                }
                if info.directory{todo.push(info.inode);}else{
                    ns.total=ns.total.checked_add(info.size).ok_or(VfsError::Range)?;
                }
            }
            ns.children.insert(parent,entries);
        }
        Ok(ns)
    }

    pub fn resolve(&self,path:&str)->Result<u64,VfsError>{
        if path=="\\" {return Ok(ROOT);}
        let rest=path.strip_prefix('\\').ok_or(VfsError::NotFound)?;
        if rest.len()>512 {return Err(VfsError::NotFound);}
        let mut parent=ROOT;
        for part in rest.split('\\'){
            if !component(part){return Err(VfsError::NotFound);}
            parent=self.children.get(&parent).ok_or(VfsError::NotDirectory)?
                .get(&part.to_ascii_lowercase()).ok_or(VfsError::NotFound)?.1.inode;
        }
        Ok(parent)
    }
    pub fn children(&self,parent:u64)->Result<Vec<(String,NodeInfo)>,VfsError>{
        Ok(self.children.get(&parent).ok_or(VfsError::NotDirectory)?.values().cloned().collect())
    }
    pub fn total_bytes(&self)->u64{self.total}
}

/// Explicit individual Windows account SID, not an SDDL expression or
/// a broad built-in group. The operator must select their actual account.
pub fn valid_account_sid(s:&str)->bool{
    let parts:Vec<_>=s.split('-').collect();
    if parts.len()!=8 || parts[0]!="S" || parts[1]!="1" {
        return false;
    }
    if !((parts[2]=="5"&&parts[3]=="21")||(parts[2]=="12"&&parts[3]=="1")) {
        return false;
    }
    parts[4..].iter().all(|p|p.parse::<u32>().ok().is_some_and(|v|v.to_string()==*p))
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::{Chunk,Manifest,VerifiedManifest,delivery::Cache};
    use crate::vfs::{FileEntry,FileIndex};
    use ed25519_dalek::{Signer,SigningKey};
    fn fixture(paths:&[&str])->(tempfile::TempDir,Vfs){
        let tmp=tempfile::tempdir().unwrap();
        let bytes=serde_json::to_vec(&FileIndex{schema:1,files:paths.iter().map(|p|FileEntry{path:(*p).into(),chunks:vec![]}).collect()}).unwrap();
        let h=blake3::hash(&bytes).to_hex().to_string();
        std::fs::write(tmp.path().join(&h),&bytes).unwrap();
        let raw=serde_json::to_vec(&Manifest{schema:1,package:"win-ns".into(),version:1,chunks:vec![Chunk{hash:h.clone(),size:bytes.len() as u32,startup:true}]}).unwrap();
        let key=SigningKey::from_bytes(&[42;32]);
        let mut msg=b"fluxbyte-manifest-v1\0".to_vec();msg.extend_from_slice(&raw);
        let m=VerifiedManifest::verify(&raw,&key.sign(&msg),&key.verifying_key(),"win-ns",1).unwrap();
        let v=Vfs::open(&m,Cache::open(tmp.path()).unwrap(),vec![],&h,0,1).unwrap();
        (tmp,v)
    }
    #[test]
    fn case_insensitive_lookup_preserves_names(){
        let (_tmp,v)=fixture(&["Assets/Hello.TXT","Assets/Other.bin"]);
        let n=WindowsNamespace::build(&v).unwrap();
        assert_eq!(n.resolve("\\aSSETS\\HELLO.txt").unwrap(),v.resolve("Assets/Hello.TXT").unwrap());
        assert_eq!(n.children(ROOT).unwrap()[0].0,"Assets");
        assert_eq!(n.resolve("\\").unwrap(),ROOT);
    }
    #[test]
    fn collisions_and_reserved_names_fail_closed(){
        for paths in [vec!["A.txt","a.TXT"],vec!["Assets/x","assets/y"],vec!["CON.txt"],vec!["LPT1"],vec!["trailing."]]{let (_tmp,v)=fixture(&paths);assert!(WindowsNamespace::build(&v).is_err());}
    }
    #[test]
    fn malformed_windows_paths_and_streams_rejected(){
        let (_tmp,v)=fixture(&["a/b.txt"]);let n=WindowsNamespace::build(&v).unwrap();
        for p in ["a\\b.txt","\\a\\..\\b.txt","\\a\\b.txt:stream","\\a\\\\b.txt","\\a/b.txt","\\\\a\\b.txt","\\a\\b.txt."]{assert!(n.resolve(p).is_err(),"{p}");}
    }
    #[test]
    fn sid_validation_rejects_broad_groups_and_sddl_injection(){
        assert!(valid_account_sid("S-1-5-21-1-2-3-1001"));
        assert!(valid_account_sid("S-1-12-1-1-2-3-4"));
        for s in ["WD","S-1-1-0","S-1-5-32-545","S-1-5-21-1-2-3-1001)(A;;GA;;;WD)","S-1-5-21-1-2-3-01"]{assert!(!valid_account_sid(s));}
    }
}
