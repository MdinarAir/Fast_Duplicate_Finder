use crate::ntfs::to_io_path;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use xxhash_rust::xxh64::Xxh64;

/// Files at or below this size are hashed in full during turbo mode (2 MiB, matching macOS).
pub const FULL_HASH_THRESHOLD: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashMode {
    /// Multi-point dual-seed xxHash64 (`t128:`).
    Turbo,
    /// Whole-file dual-seed xxHash64 (`t128f:`).
    Full,
}

impl HashMode {
    pub fn algorithm_name(&self) -> &'static str {
        match self {
            HashMode::Turbo => "t128",
            HashMode::Full => "t128f",
        }
    }
}

/// Hash a file with the same dual-seed xxHash64 algorithm as the macOS app.
pub fn hash_file(path: &Path, size: u64, is_network: bool, mode: HashMode) -> io::Result<String> {
    let io_path = to_io_path(path);
    let mut file = File::open(&io_path)?;

    let mut h0 = Xxh64::new(0);
    let mut h1 = Xxh64::new(1);
    let size_be = (size as i64).to_be_bytes();
    h0.update(&size_be);
    h1.update(&size_be);

    if size == 0 {
        return Ok(format_digest(mode, 0, 0));
    }

    match mode {
        HashMode::Full => {
            hash_full_stream(&mut file, size, 1024 * 1024, &mut h0, &mut h1)?;
            Ok(format_digest(HashMode::Full, h0.digest(), h1.digest()))
        }
        HashMode::Turbo => {
            if size <= FULL_HASH_THRESHOLD {
                let chunk = if is_network { 256 * 1024 } else { 1024 * 1024 };
                hash_full_stream(&mut file, size, chunk, &mut h0, &mut h1)?;
                return Ok(format_digest(HashMode::Turbo, h0.digest(), h1.digest()));
            }

            if is_network {
                // Ascending head -> mid -> tail 12 KiB windows (NAS/HDD friendly)
                let sample = (12 * 1024u64).min(size);
                let offsets = [
                    0u64,
                    (size / 2).saturating_sub(sample / 2),
                    size.saturating_sub(sample),
                ];
                read_windows(&mut file, size, &offsets, sample as usize, &mut h0, &mut h1)?;
            } else {
                // Local NTFS/SSD: 5 x 128 KiB windows (matching macOS ContentHasher)
                let sample = (128 * 1024u64).min(size);
                let offsets = [
                    0u64,
                    size / 4,
                    size / 2,
                    (size * 3) / 4,
                    size.saturating_sub(sample),
                ];
                read_windows(&mut file, size, &offsets, sample as usize, &mut h0, &mut h1)?;
            }

            Ok(format_digest(HashMode::Turbo, h0.digest(), h1.digest()))
        }
    }
}

fn hash_full_stream(
    file: &mut File,
    size: u64,
    chunk_size: usize,
    h0: &mut Xxh64,
    h1: &mut Xxh64,
) -> io::Result<()> {
    file.seek(SeekFrom::Start(0))?;
    let mut buf = vec![0u8; chunk_size.min(size as usize).max(4096)];
    let mut remaining = size;
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = file.read(&mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        h0.update(&buf[..n]);
        h1.update(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(())
}

fn read_windows(
    file: &mut File,
    size: u64,
    offsets: &[u64],
    sample_len: usize,
    h0: &mut Xxh64,
    h1: &mut Xxh64,
) -> io::Result<()> {
    let mut buf = vec![0u8; sample_len];
    let mut last_end: Option<u64> = None;

    for &raw_offset in offsets {
        let o = raw_offset.min(size.saturating_sub(1));
        if let Some(prev_end) = last_end {
            if o <= prev_end {
                continue;
            }
        }
        file.seek(SeekFrom::Start(o))?;
        let mut total_read = 0usize;
        while total_read < sample_len {
            let n = file.read(&mut buf[total_read..])?;
            if n == 0 {
                break;
            }
            total_read += n;
        }
        if total_read > 0 {
            h0.update(&buf[..total_read]);
            h1.update(&buf[..total_read]);
            last_end = Some(o + total_read as u64 - 1);
        }
    }
    Ok(())
}

fn format_digest(mode: HashMode, a: u64, b: u64) -> String {
    match mode {
        HashMode::Turbo => format!("t128:{:016x}{:016x}", a, b),
        HashMode::Full => format!("t128f:{:016x}{:016x}", a, b),
    }
}

pub fn algorithm_from_hash(hash: &str) -> String {
    if hash.starts_with("t128f:") {
        "t128f".into()
    } else if hash.starts_with("t128:") {
        "t128".into()
    } else if hash.starts_with("sha256:") || hash.len() == 64 {
        "sha256".into()
    } else {
        "unknown".into()
    }
}
