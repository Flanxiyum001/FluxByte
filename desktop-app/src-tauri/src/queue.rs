//! Bounded, local, manually started desktop download intents.
//! This file is not an authorization source; the transfer engine rechecks policy.
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fs::{self, File, OpenOptions}, io::{Read, Write}, path::{Path, PathBuf}};

const MAX_ITEMS: usize = 64;
const MAX_FILE: u64 = 64 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub id: u32,
    pub mode: String,
    pub selection: String,
    pub profile_digest: Option<String>,
}
impl Entry {
    fn valid(&self) -> bool {
        self.id != 0 && matches!(self.selection.as_str(), "startup" | "all")
            && match (self.mode.as_str(), self.profile_digest.as_deref()) {
                ("demo", None) => true,
                ("independent", Some(d)) => d.len() == 64 && d.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                _ => false,
            }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Data {
    schema: u32,
    next_id: u32,
    entries: Vec<Entry>,
}
impl Default for Data {
    fn default() -> Self { Self { schema: 1, next_id: 1, entries: Vec::new() } }
}
impl Data {
    fn valid(&self) -> bool {
        let mut ids = HashSet::new();
        self.schema == 1 && self.next_id != 0 && self.entries.len() <= MAX_ITEMS
            && self.entries.iter().all(|e| e.valid() && e.id < self.next_id && ids.insert(e.id))
    }
}

pub struct Store {
    path: PathBuf,
    data: Data,
    // OS-owned exclusive lock is released on exit, even after a crash.
    _lock: File,
}
fn regular_or_missing(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(true),
        Ok(_) => Err("Queue metadata must be a regular file".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}
impl Store {
    pub fn open(dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        if !fs::symlink_metadata(dir).map_err(|e| e.to_string())?.is_dir() {
            return Err("Queue directory must be a real directory".into());
        }
        let lock_path = dir.join("download-queue.lock");
        regular_or_missing(&lock_path)?;
        let lock = OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .open(lock_path).map_err(|e| e.to_string())?;
        lock.try_lock().map_err(|_| "Download queue is locked by another instance".to_string())?;
        let path = dir.join("download-queue.json");
        let data = if regular_or_missing(&path)? {
            let mut bytes = Vec::new();
            File::open(&path).map_err(|e| e.to_string())?.take(MAX_FILE + 1)
                .read_to_end(&mut bytes).map_err(|e| e.to_string())?;
            if bytes.len() as u64 > MAX_FILE { return Err("Download queue exceeds size limit".into()); }
            serde_json::from_slice::<Data>(&bytes).map_err(|_| "Invalid download queue; file preserved".to_string())?
        } else { Data::default() };
        if !data.valid() { return Err("Invalid download queue; file preserved".into()); }
        Ok(Self { path, data, _lock: lock })
    }
    pub fn entries(&self) -> Vec<Entry> { self.data.entries.clone() }
    pub fn get(&self, id: u32) -> Result<Entry, String> {
        self.data.entries.iter().find(|e| e.id == id).cloned().ok_or("Unknown queue entry".into())
    }
    fn commit(&mut self, data: Data) -> Result<(), String> {
        if !data.valid() { return Err("Invalid queue update".into()); }
        let bytes = serde_json::to_vec(&data).map_err(|e| e.to_string())?;
        if bytes.len() as u64 > MAX_FILE { return Err("Download queue exceeds size limit".into()); }
        regular_or_missing(&self.path)?;
        let dir = self.path.parent().ok_or("Queue directory unavailable")?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(|e| e.to_string())?;
        tmp.write_all(&bytes).map_err(|e| e.to_string())?;
        tmp.as_file().sync_all().map_err(|e| e.to_string())?;
        tmp.persist(&self.path).map_err(|e| e.to_string())?;
        self.data = data;
        // Best effort directory durability after successful atomic replacement.
        #[cfg(unix)]
        let _ = File::open(dir).and_then(|f| f.sync_all());
        Ok(())
    }
    pub fn add(&mut self, mode: String, selection: String, profile_digest: Option<String>) -> Result<Entry, String> {
        if self.data.entries.len() >= MAX_ITEMS { return Err("Download queue is full".into()); }
        let entry = Entry { id: self.data.next_id, mode, selection, profile_digest };
        if !entry.valid() { return Err("Invalid download intent".into()); }
        if self.data.entries.iter().any(|e| e.mode == entry.mode && e.selection == entry.selection && e.profile_digest == entry.profile_digest) {
            return Err("That download is already queued".into());
        }
        let mut next = self.data.clone();
        next.next_id = next.next_id.checked_add(1).ok_or("Download queue ID space exhausted")?;
        next.entries.push(entry.clone());
        self.commit(next)?;
        Ok(entry)
    }
    pub fn remove(&mut self, id: u32) -> Result<(), String> {
        self.get(id)?;
        let mut next = self.data.clone();
        next.entries.retain(|e| e.id != id);
        self.commit(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn persists_fifo_and_ids_without_running_anything() {
        let tmp = tempfile::tempdir().unwrap();
        let mut q = Store::open(tmp.path()).unwrap();
        let a = q.add("demo".into(), "startup".into(), None).unwrap();
        let b = q.add("independent".into(), "all".into(), Some("a".repeat(64))).unwrap();
        assert!(q.add("demo".into(), "startup".into(), None).is_err());
        assert!(Store::open(tmp.path()).is_err());
        drop(q);
        let mut q = Store::open(tmp.path()).unwrap();
        assert_eq!(q.entries(), vec![a.clone(), b.clone()]);
        q.remove(a.id).unwrap();
        let c = q.add("demo".into(), "all".into(), None).unwrap();
        assert!(c.id > b.id);
        drop(q);
        assert_eq!(Store::open(tmp.path()).unwrap().entries(), vec![b,c]);
    }
    #[test]
    fn malformed_state_is_preserved_and_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("download-queue.json");
        for bad in [br#"{"schema":2,"next_id":1,"entries":[]}"#.as_slice(), b"not JSON", br#"{"schema":1,"next_id":2,"entries":[{"id":1,"mode":"protected-game","selection":"all","profile_digest":null}]}"#] {
            fs::write(&path,bad).unwrap();
            assert!(Store::open(tmp.path()).is_err());
            assert_eq!(fs::read(&path).unwrap(),bad);
        }
    }
    #[test]
    fn rejects_unbound_external_unknown_mode_and_stale_ids() {
        let tmp = tempfile::tempdir().unwrap();
        let mut q = Store::open(tmp.path()).unwrap();
        assert!(q.add("independent".into(),"all".into(),None).is_err());
        assert!(q.add("demo".into(),"anything".into(),None).is_err());
        assert!(q.add("protected-game".into(),"all".into(),None).is_err());
        assert!(q.remove(42).is_err());
        assert!(q.entries().is_empty());
    }
    #[test]
    fn capacity_and_failed_write_do_not_mutate_memory() {
        let tmp = tempfile::tempdir().unwrap();
        let mut q = Store::open(tmp.path()).unwrap();
        for n in 0..MAX_ITEMS {
            q.add("independent".into(),"all".into(),Some(format!("{n:064x}"))).unwrap();
        }
        assert!(q.add("demo".into(),"all".into(),None).is_err());
        let before = q.entries();
        fs::remove_file(&q.path).unwrap();
        fs::create_dir(&q.path).unwrap();
        assert!(q.remove(before[0].id).is_err());
        assert_eq!(q.entries(),before);
    }
}
