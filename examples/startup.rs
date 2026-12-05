//! Synthetic demonstration only: not a game or production signing workflow.
use ed25519_dalek::{Signer, SigningKey};
use fluxbyte::{Chunk, Manifest, VerifiedManifest, verify_chunk};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let data = [vec![2u8; 1024 * 1024], vec![1u8; 64 * 1024]];
    let manifest = Manifest {
        schema: 1,
        package: "synthetic-demo".into(),
        version: 1,
        chunks: data.iter().enumerate().map(|(i, b)| Chunk {
            hash: blake3::hash(b).to_hex().to_string(),
            size: b.len() as u32,
            startup: i == 1,
        }).collect(),
    };
    // Public, deterministic fixture key; never a trusted production key.
    let key = SigningKey::from_bytes(&[42; 32]);
    let bytes = serde_json::to_vec(&manifest)?;
    let mut message = b"fluxbyte-manifest-v1\0".to_vec();
    message.extend_from_slice(&bytes);
    let verified = VerifiedManifest::verify(
        &bytes, &key.sign(&message), &key.verifying_key(), "synthetic-demo", 1,
    )?;
    let mut received = 0u64;
    for c in verified.plan() {
        let payload = data.iter().find(|b| blake3::hash(b).to_hex().as_str() == c.hash.as_str()).unwrap();
        verify_chunk(c, payload)?;
        received += u64::from(c.size);
        if received == verified.startup_bytes() {
            println!("Synthetic startup subset verified: {received}/{} bytes", verified.total_bytes());
        }
    }
    println!("Full synthetic payload verified: {received} bytes");
    Ok(())
}
