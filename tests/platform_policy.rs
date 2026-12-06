//! Run the real CLI and verify policy denial occurs before any source is used.
use ed25519_dalek::{SigningKey, Signer};
use fluxbyte::{Chunk, Manifest};
use std::{fs, path::Path, process::Command, time::{SystemTime,UNIX_EPOCH}};

fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }
fn private(path: &Path, mode:u32) {
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path,fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = (path,mode);
}

#[test]
fn external_cli_denies_unapproved_content_and_allows_exact_offline_fixture() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("fluxbyte-cache");
    fs::create_dir(&cache).unwrap(); private(&cache,0o700);
    let payload = b"independent synthetic data";
    let hash = blake3::hash(payload).to_hex().to_string();
    fs::write(cache.join(&hash),payload).unwrap();
    let bytes = serde_json::to_vec(&Manifest{schema:1,package:"independent-test".into(),version:1,
        chunks:vec![Chunk{hash,size:payload.len() as u32,startup:true}]}).unwrap();
    let manifest = tmp.path().join("manifest.json");
    fs::write(&manifest,&bytes).unwrap();
    let key = SigningKey::from_bytes(&[19;32]);
    let vk = key.verifying_key();
    let mut signed=b"fluxbyte-manifest-v1\0".to_vec(); signed.extend_from_slice(&bytes);
    let signature = hex(&key.sign(&signed).to_bytes());
    let public = hex(&vk.to_bytes());
    let policy = tmp.path().join("approval.json");
    let now=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let mut approval=serde_json::json!({"schema":1,"distribution":"independent","package":"independent-test",
        "manifest_blake3":blake3::hash(&bytes).to_hex().to_string(),
        "publisher_key_blake3":blake3::hash(&vk.to_bytes()).to_hex().to_string(),
        "expires_unix":now+3600,"operation":"fetch","max_bytes":0,"cache_dir":cache.to_str().unwrap(),
        "origins":[],"peer_endpoints":[],"redistribution_authorized":false,"index_hash":null,"mount_target":null});
    let write_policy = |value:&serde_json::Value| { fs::write(&policy,serde_json::to_vec(value).unwrap()).unwrap(); private(&policy,0o600); };
    let state = tmp.path().join("fluxbyte-policy-state");
    fs::create_dir(&state).unwrap(); private(&state,0o700);
    let registry=tmp.path().join("registry.json");
    let registry_sig=tmp.path().join("registry.sig");
    let authority=tmp.path().join("authority.pub");
    let authority_key=SigningKey::from_bytes(&[23;32]);
    fs::write(&authority,hex(&authority_key.verifying_key().to_bytes())).unwrap();
    let publish = |sequence:u64, grants:Vec<String>| {
        let bytes=serde_json::to_vec(&serde_json::json!({"schema":1,"sequence":sequence,
            "issued_unix":now,"expires_unix":now+3600,"approval_digests":grants})).unwrap();
        let mut msg=b"fluxbyte-approval-registry-v1\0".to_vec();msg.extend_from_slice(&bytes);
        fs::write(&registry,&bytes).unwrap();
        fs::write(&registry_sig,authority_key.sign(&msg).to_bytes()).unwrap();
    };
    let run = |approved:bool, origins:&[&str]| {
        let mut cmd=Command::new(env!("CARGO_BIN_EXE_fluxbyte"));
        cmd.arg("startup").arg(&manifest).arg(&signature).arg(&public)
            .arg("independent-test").arg("1").arg(&cache).arg("0").args(origins)
            .env_remove("FLUXBYTE_APPROVAL")
            .env("FLUXBYTE_REGISTRY",&registry).env("FLUXBYTE_REGISTRY_SIGNATURE",&registry_sig)
            .env("FLUXBYTE_AUTHORITY_KEY",&authority).env("FLUXBYTE_POLICY_STATE",&state);
        if approved {cmd.env("FLUXBYTE_APPROVAL",&policy);}
        cmd.output().unwrap()
    };
    let denied=run(false,&[]);
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("approval required"));
    write_policy(&approval);
    assert!(!run(true,&[]).status.success());
    let grant=blake3::hash(&fs::read(&policy).unwrap()).to_hex().to_string();
    publish(1,vec![grant.clone()]);
    let success=run(true,&[]);
    assert!(success.status.success(), "{}",String::from_utf8_lossy(&success.stderr));
    let unapproved=run(true,&["https://example.invalid/chunks"]);
    assert!(!unapproved.status.success());
    assert!(String::from_utf8_lossy(&unapproved.stderr).contains("unapproved source"));
    approval["distribution"]="steam".into(); write_policy(&approval);
    assert!(!run(true,&[]).status.success());
    approval["distribution"]="independent".into(); approval["expires_unix"]=now.into(); write_policy(&approval);
    assert!(!run(true,&[]).status.success());
    approval["expires_unix"]=(now+3600).into(); write_policy(&approval);
    assert!(run(true,&[]).status.success());
    // A newer empty registry revokes the grant; replay remains denied across processes.
    publish(2,vec![]);
    let revoked=run(true,&[]);
    assert!(!revoked.status.success());
    assert!(String::from_utf8_lossy(&revoked.stderr).contains("revoked signed registry"));
    publish(1,vec![grant.clone()]);
    let rollback=run(true,&[]);
    assert!(!rollback.status.success());
    assert!(String::from_utf8_lossy(&rollback.stderr).contains("rollback"));
    publish(3,vec![grant]);
    assert!(run(true,&[]).status.success());
    fs::write(cache.join("appmanifest_123.acf"),b"not a FluxByte chunk").unwrap();
    assert!(!run(true,&[]).status.success());
}
