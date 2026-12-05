//! Original, publisher-integrated terminal mini-game. All assets synthetic.
//! Artificial source latency models missing content; not a network benchmark.
#![forbid(unsafe_code)]
use ed25519_dalek::{Signer, SigningKey};
use fluxbyte::{Chunk, Manifest, VerifiedManifest};
use fluxbyte::delivery::{Cache, ChunkSource, DeliveryError};
use fluxbyte::instant::{AssetEntry, AssetIndex, Prepared, Phase};
use std::collections::HashMap;
use std::io::{self, Write};
use std::thread;
use std::time::{Duration, Instant};

struct DemoSource(HashMap<String, Vec<u8>>);
impl ChunkSource for DemoSource {
    fn fetch(&self, chunk: &Chunk) -> Result<Vec<u8>, DeliveryError> {
        thread::sleep(Duration::from_millis(80));
        self.0.get(&chunk.hash).cloned().ok_or(DeliveryError::Response)
    }
}
fn add(data: Vec<u8>, startup: bool, chunks: &mut Vec<Chunk>, source: &mut HashMap<String, Vec<u8>>) -> String {
    let hash = blake3::hash(&data).to_hex().to_string();
    chunks.push(Chunk { hash: hash.clone(), size: data.len() as u32, startup });
    source.insert(hash.clone(), data);
    hash
}

fn room(bytes: &[u8]) -> Result<&str, std::str::Utf8Error> {
    std::str::from_utf8(bytes).map(str::trim_end)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let scripted = std::env::args().any(|s| s == "--scripted");
    let predictive = std::env::args().any(|s| s == "--predictive");
    let mut chunks = Vec::new();
    let mut source = HashMap::new();
    let mut assets = Vec::new();
    for (i, text) in ["Dock: find the first energy cell!", "Cave: the second cell glows.", "Tower: the final cell powers your ship."].iter().enumerate() {
        let mut bytes = text.as_bytes().to_vec();
        if i > 0 { bytes.resize(1024 * 1024, b' '); }
        let hash = add(bytes, i == 0, &mut chunks, &mut source);
        assets.push(AssetEntry { id: format!("room{i}"), startup: i == 0, chunks: vec![hash] });
    }
    // Additional optional synthetic data, not required for initial gameplay.
    for i in 0..6u8 { add(vec![i; 1024 * 1024], false, &mut chunks, &mut source); }
    let index = add(serde_json::to_vec(&AssetIndex { schema: 1, assets })?, true, &mut chunks, &mut source);
    let manifest = Manifest { schema: 1, package: "fluxbyte-cell-quest-demo".into(), version: 1, chunks };
    let key = SigningKey::from_bytes(&[42;32]); // public synthetic fixture only
    let bytes = serde_json::to_vec(&manifest)?;
    let mut message = b"fluxbyte-manifest-v1\0".to_vec();
    message.extend_from_slice(&bytes);
    let verified = VerifiedManifest::verify(&bytes, &key.sign(&message), &key.verifying_key(), "fluxbyte-cell-quest-demo", 1)?;
    let tmp = tempfile::tempdir()?;
    let start = Instant::now();
    let mut p = Prepared::prepare(&verified, Cache::open(tmp.path())?, vec![Box::new(DemoSource(source))], &index, verified.total_bytes())?;
    let first = p.startup_asset("room0")?;
    let progress = p.progress();
    assert!(progress.verified_bytes < progress.total_bytes);
    println!("CELL QUEST — native terminal demo");
    println!("First playable room at {:?}: {}/{} bytes verified", start.elapsed(), progress.verified_bytes, progress.total_bytes);
    println!("{}", room(&first)?);
    println!("Collect energy cells to escape. Type c to collect, n to move, q to quit.");
    // Flush the first playable room before any deferred source request.
    io::stdout().flush()?;
    if predictive {
        p.enable_prediction(2*1024*1024)?;
        p.seed_transition("room0","room1")?;
        p.seed_transition("room1","room2")?;
        p.observe_asset("room0")?;
    }
    let mut session = p.start()?;
    let mut level = 0;
    let mut collected = false;
    let mut score = 0;
    let mut script = ["c","n","c","n","c"].into_iter();
    loop {
        let command = if scripted { script.next().unwrap_or("q").to_owned() } else {
            print!("> "); io::stdout().flush()?;
            let mut input = String::new();
            if io::stdin().read_line(&mut input)? == 0 { break; }
            input
        };
        match command.trim() {
            "q" => break,
            "c" if !collected => {
                collected = true; score += 1;
                println!("Energy cells: {score}/3");
                if score == 3 { println!("You escaped!"); break; }
            }
            "n" if collected && level < 2 => {
                let id = format!("room{}", level+1);
                let wait_start = Instant::now();
                loop {
                    if let Some(data) = session.read_asset(&id)? {
                        level += 1; collected = false;
                        println!("{}", room(&data)?);
                        break;
                    }
                    if wait_start.elapsed() > Duration::from_secs(10) { return Err("demo asset timeout".into()); }
                    // Loading boundary; no unverified or fabricated content used.
                    thread::sleep(Duration::from_millis(20));
                }
            }
            _ => println!("Collect the current cell before moving on."),
        }
    }
    if scripted {
        assert_eq!(score, 3);
        let final_state = session.wait();
        assert_eq!(final_state.phase, Phase::Complete);
        assert_eq!(final_state.verified_bytes, final_state.total_bytes);
        if let Some(stats) = session.prediction_stats() {
            println!("Prediction-prioritized logical bytes: {} (cap {})",stats.prioritized_bytes,stats.priority_limit);
        }
        println!("Full background delivery at {:?}: {} bytes", start.elapsed(), final_state.verified_bytes);
    } else {
        session.cancel();
    }
    Ok(())
}
