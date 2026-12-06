//! Session-local desktop download preferences. The WebView can only choose
//! a rate at or below the trusted launch-environment ceiling.
use fluxbyte::bandwidth::PayloadRate;
use serde::Serialize;
use std::ffi::OsStr;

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
#[cfg(test)]
mod tests{
    use super::*;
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
