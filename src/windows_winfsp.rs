//! Optional Windows WinFsp data-only adapter. All callbacks use the portable
//! verified VFS. No direct filesystem driver APIs or unsafe code in FluxByte.
use crate::vfs::{Vfs,VfsError,NodeInfo,ROOT,MAX_READ};
use crate::windows_namespace::{WindowsNamespace,valid_account_sid};
use crate::delivery::DeliveryError;
use std::{io, sync::{Mutex,MutexGuard}};
use winfsp_wrs::{self as w,FileSystemInterface,FileInfo,FileAttributes,FileAccessRights,CreateOptions,DirInfo,VolumeInfo,SecurityDescriptor,PSecurityDescriptor,U16CStr,U16CString,NTSTATUS};

fn status(e:VfsError)->NTSTATUS{
    match e{
        VfsError::Revoked=>w::STATUS_ACCESS_DENIED,
        VfsError::NotFound=>w::STATUS_OBJECT_NAME_NOT_FOUND,
        VfsError::NotDirectory=>w::STATUS_NOT_A_DIRECTORY,
        VfsError::NotFile=>w::STATUS_FILE_IS_A_DIRECTORY,
        VfsError::Range=>w::STATUS_INVALID_PARAMETER,
        VfsError::Delivery(DeliveryError::Budget)=>w::STATUS_DISK_FULL,
        _=>w::STATUS_IO_DEVICE_ERROR,
    }
}
fn attr(info:NodeInfo)->FileAttributes{
    if info.directory{FileAttributes::DIRECTORY|FileAttributes::NOT_CONTENT_INDEXED}
    else{FileAttributes::READONLY|FileAttributes::NOT_CONTENT_INDEXED}
}
fn metadata(info:NodeInfo)->FileInfo{
    let mut f=FileInfo::default();
    f.set_file_attributes(attr(info)).set_file_size(info.size)
        .set_allocation_size(info.size.div_ceil(4096)*4096)
        .set_index_number(info.inode).set_time(116444736000000000);
    f
}

struct Adapter{
    vfs:Mutex<Vfs>,
    ns:WindowsNamespace,
    file_acl:SecurityDescriptor,
    directory_acl:SecurityDescriptor,
}
impl Adapter{
    fn new(vfs:Vfs,sid:&str)->Result<Self,Box<dyn std::error::Error>>{
        if !valid_account_sid(sid){return Err("explicit individual account SID required".into());}
        let ns=WindowsNamespace::build(&vfs)?;
        // SYSTEM owns the immutable descriptors; the selected account gets
        // read rights only, plus traverse for directories. No everyone ACE.
        let acl=|mask:&str| -> Result<SecurityDescriptor,Box<dyn std::error::Error>>{
            let sddl=U16CString::from_str(format!("O:SYG:SYD:P(A;;{mask};;;{sid})"))?;
            let sd=SecurityDescriptor::from_wstr(&sddl)?;
            if sd.is_empty(){return Err("empty security descriptor".into());}
            Ok(sd)
        };
        Ok(Self{vfs:Mutex::new(vfs),ns,file_acl:acl("0x120089")?,directory_acl:acl("0x1200A9")?})
    }
    fn lock(&self)->Result<MutexGuard<'_,Vfs>,NTSTATUS>{
        self.vfs.lock().map_err(|_|w::STATUS_IO_DEVICE_ERROR)
    }
    fn info(&self,ino:usize)->Result<NodeInfo,NTSTATUS>{self.lock()?.info(ino as u64).map_err(status)}
    fn path(&self,name:&U16CStr)->Result<NodeInfo,NTSTATUS>{
        let path=name.to_string().map_err(|_|w::STATUS_OBJECT_NAME_INVALID)?;
        let ino=self.ns.resolve(&path).map_err(status)?;
        self.info(ino as usize)
    }
    fn acl(&self,info:NodeInfo)->PSecurityDescriptor{
        if info.directory{self.directory_acl.as_ptr()}else{self.file_acl.as_ptr()}
    }
}
impl FileSystemInterface for Adapter{
    type FileContext=usize;
    const GET_VOLUME_INFO_DEFINED:bool=true;
    const GET_SECURITY_BY_NAME_DEFINED:bool=true;
    const GET_SECURITY_DEFINED:bool=true;
    const OPEN_DEFINED:bool=true;
    // WinFsp's create dispatcher requires the create/open/overwrite
    // entry points even for a read-only volume. Never allow mutations.
    const CREATE_DEFINED:bool=true;
    const OVERWRITE_DEFINED:bool=true;
    const CLOSE_DEFINED:bool=true;
    const GET_FILE_INFO_DEFINED:bool=true;
    const READ_DEFINED:bool=true;
    const READ_DIRECTORY_DEFINED:bool=true;

    fn get_volume_info(&self)->Result<VolumeInfo,NTSTATUS>{
        self.lock()?.check_access().map_err(status)?;
        VolumeInfo::new(self.ns.total_bytes(),0,w::u16str!("FluxByte"))
            .map_err(|_|w::STATUS_INVALID_PARAMETER)
    }
    fn get_security_by_name(&self,name:&U16CStr,_:impl Fn()->Option<FileAttributes>)
        ->Result<(FileAttributes,PSecurityDescriptor,bool),NTSTATUS>{
        let info=self.path(name)?;
        Ok((attr(info),self.acl(info),false))
    }
    fn get_security(&self,ino:usize)->Result<PSecurityDescriptor,NTSTATUS>{
        Ok(self.acl(self.info(ino)?))
    }
    fn open(&self,name:&U16CStr,opts:CreateOptions,access:FileAccessRights)->Result<(usize,FileInfo),NTSTATUS>{
        let info=self.path(name)?;
        if opts.is(CreateOptions::FILE_DELETE_ON_CLOSE) || opts.is(CreateOptions::FILE_OPEN_BY_FILE_ID){
            return Err(w::STATUS_ACCESS_DENIED);
        }
        // Accept only concrete read/control/synchronize rights, and directory
        // traverse. WinFsp also evaluates the supplied ACL and read-only flag.
        let allowed=if info.directory{0x1200a9}else{0x120089};
        if access.0 & !allowed != 0{return Err(w::STATUS_ACCESS_DENIED);}
        if info.directory && opts.is(CreateOptions::FILE_NON_DIRECTORY_FILE){return Err(w::STATUS_FILE_IS_A_DIRECTORY);}
        if !info.directory && opts.is(CreateOptions::FILE_DIRECTORY_FILE){return Err(w::STATUS_NOT_A_DIRECTORY);}
        Ok((info.inode as usize,metadata(info)))
    }
    fn create(&self,_:&U16CStr,_:w::CreateFileInfo,_:SecurityDescriptor)->Result<(usize,FileInfo),NTSTATUS>{
        Err(w::STATUS_MEDIA_WRITE_PROTECTED)
    }
    fn overwrite(&self,_:usize,_:FileAttributes,_:bool,_:u64)->Result<FileInfo,NTSTATUS>{
        Err(w::STATUS_MEDIA_WRITE_PROTECTED)
    }
    fn close(&self,_:usize){}
    fn get_file_info(&self,ino:usize)->Result<FileInfo,NTSTATUS>{Ok(metadata(self.info(ino)?))}
    fn read(&self,ino:usize,buffer:&mut [u8],offset:u64)->Result<usize,NTSTATUS>{
        // Refuse oversized reads rather than returning misleading short reads.
        if buffer.len()>MAX_READ{return Err(w::STATUS_INVALID_PARAMETER);}
        let bytes=self.lock()?.read(ino as u64,offset,buffer.len()).map_err(status)?;
        if bytes.is_empty() && !buffer.is_empty(){return Err(w::STATUS_END_OF_FILE);}
        buffer[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }
    fn read_directory(&self,ino:usize,marker:Option<&U16CStr>,mut add:impl FnMut(DirInfo)->bool)->Result<(),NTSTATUS>{
        let info=self.info(ino)?;
        let mut entries=Vec::new();
        if ino as u64!=ROOT{
            entries.push((".".into(),info));
            entries.push(("..".into(),self.info(info.parent as usize)?));
        }
        entries.extend(self.ns.children(ino as u64).map_err(status)?);
        let marker=marker.map(|m|m.to_string().map(|s|s.to_ascii_lowercase())).transpose().map_err(|_|w::STATUS_INVALID_PARAMETER)?;
        for (name,node) in entries{
            if marker.as_ref().is_some_and(|m|name.to_ascii_lowercase().as_str()<=m.as_str()){continue;}
            if !add(DirInfo::from_str(metadata(node),&name)){break;}
        }
        Ok(())
    }
}

/// Explicit drive letter only. No existing-directory mount, UNC prefix,
/// drive replacement, service installation, or automatic application launch.
/// The caller must use a patched WinFsp installation and an unprivileged
/// test account. Enter or stdin EOF stops the foreground filesystem.
pub fn mount(vfs:Vfs,drive:&str,sid:&str)->Result<(),Box<dyn std::error::Error>>{
    let b=drive.as_bytes();
    if b.len()!=2||!matches!(b[0],b'D'..=b'Z'|b'd'..=b'z')||b[1]!=b':'{
        return Err("choose an unused drive letter D: through Z:".into());
    }
    let drive=drive.to_ascii_uppercase();
    if std::path::Path::new(&format!("{drive}\\")).exists(){return Err("drive already exists".into());}
    let adapter=Adapter::new(vfs,sid)?;
    let mut params=w::Params::default();
    params.volume_params.set_read_only_volume(true).set_case_sensitive_search(false)
        .set_case_preserved_names(true).set_unicode_on_disk(true).set_persistent_acls(true)
        .set_named_streams(false).set_reparse_point(false).set_hard_links(false)
        .set_allow_open_in_kernel_mode(false).set_sector_size(4096)
        .set_sectors_per_allocation_unit(1).set_max_component_length(128);
    params.volume_params.set_file_info_timeout(0);
    params.volume_params.set_file_system_name(w::u16cstr!("FluxByte")).map_err(|_|"invalid filesystem name")?;
    let mountpoint=U16CString::from_str(&drive)?;
    w::init()?;
    let fs=w::FileSystem::start(params,Some(&mountpoint),adapter)
        .map_err(|s|io::Error::other(format!("WinFsp mount failed: NTSTATUS {s:#x}")))?;
    println!("Mounted {drive} (read-only assets). Press Enter to unmount.");
    let result=io::stdin().read_line(&mut String::new());
    fs.stop();
    result?;
    Ok(())
}
