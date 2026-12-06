//! Operator-provisioned signed catalog. It is an additional desktop gate,
//! never a replacement for manifest, approval or registry verification.
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, path::{Path, PathBuf}, time::{SystemTime, UNIX_EPOCH}};
use super::{hex, read_limited};

const MAX_BYTES: u64 = 256 * 1024;
const MAX_ENTRIES: usize = 256;
const MAX_AGE: u64 = 24 * 60 * 60;
const DOMAIN: &[u8] = b"fluxbyte-desktop-catalog-v1\0";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub package: String,
    pub publisher: String,
    pub title: String,
    pub distribution: String,
    pub profile_blake3: String,
    pub publisher_key_blake3: String,
    pub manifest_blake3: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    schema: u32,
    issued_unix: u64,
    expires_unix: u64,
    entries: Vec<Entry>,
}
fn digest(s: &str) -> bool {
    s.len()==64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn label(s: &str) -> bool {
    !s.is_empty() && s.len()<=128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(&b))
}
fn verify(bytes: &[u8], sig: &Signature, key: &VerifyingKey, now: u64) -> Result<Document,String> {
    if bytes.len() as u64>MAX_BYTES || key==&SigningKey::from_bytes(&[42;32]).verifying_key() {
        return Err("Invalid catalog authority or size".into());
    }
    let mut signed=DOMAIN.to_vec();
    signed.extend_from_slice(bytes);
    key.verify_strict(&signed,sig).map_err(|_|"Invalid catalog signature".to_string())?;
    let doc:Document=serde_json::from_slice(bytes).map_err(|_|"Invalid catalog schema".to_string())?;
    if doc.schema!=1 || doc.issued_unix>now || doc.expires_unix<=now
        || doc.expires_unix-doc.issued_unix>MAX_AGE || doc.entries.len()>MAX_ENTRIES {
        return Err("Invalid or expired catalog".into());
    }
    let mut packages=HashSet::new();
    let mut profiles=HashSet::new();
    for e in &doc.entries {
        if e.distribution!="independent" || !label(&e.package) || !label(&e.publisher) || !label(&e.title)
            || e.package=="desktop-offline-demo" || !digest(&e.profile_blake3)
            || !digest(&e.publisher_key_blake3) || !digest(&e.manifest_blake3)
            || !packages.insert(&e.package) || !profiles.insert(&e.profile_blake3) {
            return Err("Invalid or duplicate catalog entry".into());
        }
    }
    Ok(doc)
}
impl Document {
    fn matches(&self, package:&str, profile:&[u8], key:&VerifyingKey, manifest:&[u8])->Result<(),String> {
        let p=blake3::hash(profile).to_hex();
        let k=blake3::hash(&key.to_bytes()).to_hex();
        let m=blake3::hash(manifest).to_hex();
        if self.entries.iter().any(|e|e.package==package && e.profile_blake3==p.as_str()
            && e.publisher_key_blake3==k.as_str() && e.manifest_blake3==m.as_str()) {Ok(())}
        else {Err("Provisioned content is not in the signed catalog".into())}
    }
}
#[derive(Clone)]
pub struct Config {
    document:PathBuf,
    signature:PathBuf,
    authority:PathBuf,
}
impl Config {
    pub fn from_env()->Option<Self> {
        Some(Self {
            document:std::env::var_os("FLUXBYTE_DESKTOP_CATALOG")?.into(),
            signature:std::env::var_os("FLUXBYTE_DESKTOP_CATALOG_SIGNATURE")?.into(),
            authority:std::env::var_os("FLUXBYTE_AUTHORITY_KEY")?.into(),
        })
    }
    fn load(&self)->Result<Document,String> {
        let read=|p:&Path,n|read_limited(p,n).map_err(|_|"Catalog metadata unavailable".to_string());
        let bytes=read(&self.document,MAX_BYTES)?;
        let sig=Signature::from_bytes(&read(&self.signature,64)?.try_into().map_err(|_|"Invalid catalog signature length")?);
        let key_bytes=read(&self.authority,64)?;
        let key=hex::<32>(std::str::from_utf8(&key_bytes).map_err(|_|"Invalid authority key")?)
            .map_err(|_|"Invalid authority key")?;
        let key=VerifyingKey::from_bytes(&key).map_err(|_|"Invalid authority key")?;
        let now=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|"Clock unavailable")?.as_secs();
        verify(&bytes,&sig,&key,now)
    }
    pub fn entries(&self)->Result<Vec<Entry>,String> {Ok(self.load()?.entries)}
    pub fn check(&self,package:&str,profile:&[u8],key:&VerifyingKey,manifest:&[u8])->Result<(),String> {
        self.load()?.matches(package,profile,key,manifest)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;
    fn sign(bytes:&[u8], key:&SigningKey)->Signature {
        let mut message=DOMAIN.to_vec();message.extend_from_slice(bytes);key.sign(&message)
    }
    fn fixture(key:&VerifyingKey)->serde_json::Value {
        serde_json::json!({"schema":1,"issued_unix":100,"expires_unix":200,"entries":[{
            "package":"indie-demo","publisher":"Example studio","title":"Example assets","distribution":"independent",
            "profile_blake3":blake3::hash(b"profile").to_hex().to_string(),
            "publisher_key_blake3":blake3::hash(&key.to_bytes()).to_hex().to_string(),
            "manifest_blake3":blake3::hash(b"manifest").to_hex().to_string()
        }]})
    }
    #[test]
    fn catalog_requires_signature_freshness_and_exact_binding() {
        let key=SigningKey::from_bytes(&[23;32]);let publisher=SigningKey::from_bytes(&[19;32]).verifying_key();
        let bytes=serde_json::to_vec(&fixture(&publisher)).unwrap();let sig=sign(&bytes,&key);
        let doc=verify(&bytes,&sig,&key.verifying_key(),150).unwrap();
        assert!(doc.matches("indie-demo",b"profile",&publisher,b"manifest").is_ok());
        assert!(doc.matches("other",b"profile",&publisher,b"manifest").is_err());
        assert!(doc.matches("indie-demo",b"changed",&publisher,b"manifest").is_err());
        assert!(doc.matches("indie-demo",b"profile",&publisher,b"changed").is_err());
        assert!(doc.matches("indie-demo",b"profile",&key.verifying_key(),b"manifest").is_err());
        assert!(verify(&bytes,&sig,&key.verifying_key(),200).is_err());
        assert!(verify(&bytes,&sig,&key.verifying_key(),99).is_err());
        assert!(verify(&bytes,&sig,&publisher,150).is_err());
        assert!(verify(b"{}",&sig,&key.verifying_key(),150).is_err());
        let demo=SigningKey::from_bytes(&[42;32]);
        assert!(verify(&bytes,&sign(&bytes,&demo),&demo.verifying_key(),150).is_err());
    }
    #[test]
    fn rejects_protected_distribution_unknown_fields_and_duplicates() {
        let key=SigningKey::from_bytes(&[23;32]);
        let base=fixture(&key.verifying_key());
        let mut bad=base.clone();bad["entries"][0]["distribution"]="steam".into();
        let mut unknown=base.clone();unknown["entries"][0]["url"]="https://example.invalid".into();
        let mut duplicate=base.clone();duplicate["entries"].as_array_mut().unwrap().push(base["entries"][0].clone());
        for value in [bad,unknown,duplicate] {
            let bytes=serde_json::to_vec(&value).unwrap();
            assert!(verify(&bytes,&sign(&bytes,&key),&key.verifying_key(),150).is_err());
        }
    }
}
