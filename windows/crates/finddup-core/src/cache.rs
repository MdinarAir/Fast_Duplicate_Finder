use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheEntry {
    pub size: u64,
    pub mtime_epoch: i64,
    pub turbo_hash: Option<String>,
    pub full_hash: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct HashCache {
    pub entries: HashMap<String, CacheEntry>,
}

impl HashCache {
    pub fn default_path() -> Option<PathBuf> {
        let base = dirs::cache_dir()?;
        Some(base.join("finddup").join("hash_cache_v1.json"))
    }

    pub fn load_default() -> Self {
        let Some(path) = Self::default_path() else {
            return Self::default();
        };
        let Ok(bytes) = fs::read(&path) else {
            return Self::default();
        };
        serde_json::from_slice(&bytes).unwrap_or_default()
    }

    pub fn save_default(&self) {
        let Some(path) = Self::default_path() else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        // Cap cache size to prevent unbounded growth
        let Ok(bytes) = serde_json::to_vec(self) else {
            return;
        };
        let tmp = path.with_extension("json.tmp");
        if fs::write(&tmp, bytes).is_ok() {
            let _ = fs::rename(&tmp, &path);
        }
    }

    pub fn get_hash(&self, path_key: &str, size: u64, mtime_epoch: i64, full: bool) -> Option<&str> {
        let entry = self.entries.get(path_key)?;
        if entry.size != size || entry.mtime_epoch != mtime_epoch {
            return None;
        }
        if full {
            entry.full_hash.as_deref()
        } else {
            entry.turbo_hash.as_deref()
        }
    }

    pub fn put_hash(&mut self, path_key: String, size: u64, mtime_epoch: i64, hash: String, full: bool) {
        let entry = self.entries.entry(path_key).or_insert_with(|| CacheEntry {
            size,
            mtime_epoch,
            turbo_hash: None,
            full_hash: None,
        });
        if entry.size != size || entry.mtime_epoch != mtime_epoch {
            entry.size = size;
            entry.mtime_epoch = mtime_epoch;
            entry.turbo_hash = None;
            entry.full_hash = None;
        }
        if full {
            entry.full_hash = Some(hash);
        } else {
            entry.turbo_hash = Some(hash);
        }
    }
}
