//! Optional Linux FUSE adapter. Read-only, owner-only, non-executable mount.
use crate::vfs::{NodeInfo,Vfs,VfsError,ROOT};
use crate::delivery::DeliveryError;
use fuser::{FileAttr,FileType,Filesystem,MountOption,ReplyAttr,ReplyData,ReplyDirectory,ReplyEmpty,ReplyEntry,ReplyOpen,Request};
use std::ffi::OsStr;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration,UNIX_EPOCH};

const TTL: Duration=Duration::ZERO;

fn errno(error:VfsError)->i32 {
    match error {
        VfsError::Revoked=>libc::EACCES,
        VfsError::NotFound=>libc::ENOENT,
        VfsError::NotDirectory=>libc::ENOTDIR,
        VfsError::NotFile=>libc::EISDIR,
        VfsError::Range=>libc::EINVAL,
        VfsError::Delivery(DeliveryError::Budget)=>libc::ENOSPC,
        _=>libc::EIO,
    }
}
fn kind(info:NodeInfo)->FileType { if info.directory {FileType::Directory} else {FileType::RegularFile} }

struct Adapter { vfs:Vfs,uid:u32,gid:u32 }
impl Adapter {
    fn attr(&self,info:NodeInfo)->FileAttr {
        FileAttr { ino:info.inode,size:info.size,blocks:info.size.div_ceil(512),
            atime:UNIX_EPOCH,mtime:UNIX_EPOCH,ctime:UNIX_EPOCH,crtime:UNIX_EPOCH,
            kind:kind(info),perm:if info.directory {0o500} else {0o400},nlink:if info.directory {2} else {1},
            uid:self.uid,gid:self.gid,rdev:0,blksize:4096,flags:0 }
    }
}
impl Filesystem for Adapter {
    fn lookup(&mut self,_:&Request<'_>,parent:u64,name:&OsStr,reply:ReplyEntry) {
        let Some(name)=name.to_str() else {reply.error(libc::ENOENT);return;};
        match self.vfs.lookup(parent,name).and_then(|i|self.vfs.info(i)) {
            Ok(info)=>reply.entry(&TTL,&self.attr(info),0),Err(e)=>reply.error(errno(e))
        }
    }
    fn getattr(&mut self,_:&Request<'_>,ino:u64,_fh:Option<u64>,reply:ReplyAttr) {
        match self.vfs.info(ino) {Ok(info)=>reply.attr(&TTL,&self.attr(info)),Err(e)=>reply.error(errno(e))}
    }
    fn open(&mut self,_:&Request<'_>,ino:u64,flags:i32,reply:ReplyOpen) {
        if flags & libc::O_ACCMODE != libc::O_RDONLY || flags & libc::O_TRUNC != 0 {
            reply.error(libc::EROFS);return;
        }
        match self.vfs.info(ino) {
            Ok(i) if i.directory=>reply.error(libc::EISDIR),
            // FOPEN_DIRECT_IO: do not satisfy later reads from the kernel page cache.
            Ok(_)=>reply.opened(ino,1),
            Err(e)=>reply.error(errno(e)),
        }
    }
    fn opendir(&mut self,_:&Request<'_>,ino:u64,_flags:i32,reply:ReplyOpen) {
        match self.vfs.info(ino) {
            Ok(i) if i.directory=>reply.opened(ino,0),
            Ok(_)=>reply.error(libc::ENOTDIR),
            Err(e)=>reply.error(errno(e)),
        }
    }
    fn read(&mut self,_:&Request<'_>,ino:u64,_fh:u64,offset:i64,size:u32,_flags:i32,_lock_owner:Option<u64>,reply:ReplyData) {
        if offset<0 {reply.error(libc::EINVAL);return;}
        match self.vfs.read(ino,offset as u64,size as usize) {
            Ok(bytes)=>reply.data(&bytes),Err(e)=>reply.error(errno(e)),
        }
    }
    fn readdir(&mut self,_:&Request<'_>,ino:u64,_fh:u64,offset:i64,mut reply:ReplyDirectory) {
        if offset<0 {reply.error(libc::EINVAL);return;}
        let result=(||{
            let info=self.vfs.info(ino)?;
            let children=self.vfs.children(ino)?;
            let mut entries=vec![(".".to_string(),info),("..".to_string(),self.vfs.info(info.parent)?)];
            entries.extend(children);
            Ok::<_,VfsError>(entries)
        })();
        match result {
            Ok(entries)=>{
                for (i,(name,info)) in entries.into_iter().enumerate().skip(offset as usize) {
                    if reply.add(info.inode,(i+1) as i64,kind(info),name) {break;}
                }
                reply.ok();
            }
            Err(e)=>reply.error(errno(e)),
        }
    }
    fn flush(&mut self,_:&Request<'_>,_ino:u64,_fh:u64,_lock_owner:u64,reply:ReplyEmpty) {reply.ok();}
}

/// Mount an existing empty directory in the foreground. Never grant
/// allow_other/allow_root, never mount over the backing cache, never execute.
/// Use an unprivileged account and a private, operator-controlled mountpoint.
pub fn mount(vfs:Vfs,mountpoint:&Path)->io::Result<()> {
    let invalid=|m|io::Error::new(io::ErrorKind::InvalidInput,m);
    let metadata=std::fs::symlink_metadata(mountpoint)?;
    if !metadata.is_dir() || std::fs::read_dir(mountpoint)?.next().is_some() {
        return Err(invalid("mountpoint must be an existing empty real directory"));
    }
    let path=mountpoint.canonicalize()?;
    let cache=vfs.cache_root();
    if path.starts_with(cache)||cache.starts_with(&path) {
        return Err(invalid("cache and mountpoint must be separate directory trees"));
    }
    debug_assert!(vfs.info(ROOT).is_ok());
    let adapter=Adapter {vfs,uid:metadata.uid(),gid:metadata.gid()};
    fuser::mount2(adapter,path,&[
        MountOption::RO,MountOption::NoExec,MountOption::NoSuid,MountOption::NoDev,
        MountOption::DefaultPermissions,MountOption::FSName("fluxbyte".into()),
    ])
}
