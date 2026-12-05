fn main(){
    #[cfg(all(target_os="windows",feature="windows-winfsp"))]
    winfsp_wrs_build::build();
}
