use crate::cache::HashCache;
use crate::hasher::{algorithm_from_hash, hash_file, HashMode};
use crate::models::{
    DuplicateGroup, FileInfo, PurposeRisk, ScanOptions, ScanProgress, ScanResult, ScanStats,
    ScanTiming,
};
use crate::ntfs::{
    is_cloud_placeholder, is_hidden, is_network_path, is_noise_or_system_dir, is_reparse_point,
    normalize_path_key, physical_file_id,
};
use crate::purpose::{evaluate_purpose_risk, sort_for_keep_preference};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, UNIX_EPOCH};
use uuid::Uuid;
use walkdir::WalkDir;

/// Remove duplicate or nested roots so subtrees are never walked twice.
pub fn deduplicate_roots(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut normalized: Vec<(PathBuf, String)> = roots
        .iter()
        .map(|p| (p.clone(), normalize_path_key(p)))
        .collect();
    normalized.sort_by_key(|(_, k)| k.len());

    let mut kept: Vec<(PathBuf, String)> = Vec::with_capacity(normalized.len());
    for (path, key) in normalized {
        let lower = key.to_ascii_lowercase();
        let covered = kept.iter().any(|(_, existing)| {
            let ex = existing.to_ascii_lowercase();
            lower == ex
                || lower.starts_with(&format!("{}/", ex))
                || lower.starts_with(&format!("{}\\", ex))
        });
        if !covered {
            kept.push((path, key));
        }
    }
    kept.into_iter().map(|(p, _)| p).collect()
}

/// Run a full duplicate scan across one or more local NTFS or SMB/NAS roots.
pub fn scan_duplicates<F>(
    options: &ScanOptions,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> ScanResult
where
    F: FnMut(ScanProgress) + Send,
{
    let total_start = Instant::now();
    let mut stats = ScanStats::default();
    let mut timing = ScanTiming::default();

    let roots = deduplicate_roots(&options.roots);
    if roots.is_empty() {
        return ScanResult {
            groups: Vec::new(),
            stats,
            timing,
            cancelled: false,
        };
    }

    let excluded_exts: HashSet<String> = options
        .excluded_extensions
        .iter()
        .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    // Phase 1: Enumerate files across roots (0% -> 45%)
    let enum_start = Instant::now();
    let mut all_files: Vec<FileInfo> = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut visited: usize = 0;
    let mut last_emit = Instant::now();
    let root_count = roots.len();
    let any_network = roots.iter().any(|r| is_network_path(r));

    for (root_idx, root) in roots.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let root_is_network = is_network_path(root);
        let root_name = root
            .file_name()
            .and_then(|n| n.to_str())
            .map(String::from)
            .unwrap_or_else(|| root.to_string_lossy().into_owned());

        let walker = WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| {
                if entry.depth() == 0 {
                    return true;
                }
                if let Some(name) = entry.file_name().to_str() {
                    if options.skip_system && is_noise_or_system_dir(name) {
                        return false;
                    }
                    if options.skip_hidden && name.starts_with('.') {
                        return false;
                    }
                }
                if let Ok(meta) = entry.metadata() {
                    if is_reparse_point(&meta) {
                        return false;
                    }
                    if options.skip_hidden && is_hidden(entry.path(), &meta) {
                        return false;
                    }
                }
                true
            });

        for entry_res in walker {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            visited += 1;
            let Ok(entry) = entry_res else {
                stats.error_files += 1;
                continue;
            };
            if !entry.file_type().is_file() {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                stats.error_files += 1;
                continue;
            };
            if options.skip_cloud_placeholders && is_cloud_placeholder(&meta) {
                stats.skipped_cloud_files += 1;
                continue;
            }
            let size = meta.len();
            if size == 0 || size < options.min_size_bytes || size > options.max_size_bytes {
                continue;
            }

            let path = entry.path();
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase())
                .unwrap_or_default();
            if !ext.is_empty() && excluded_exts.contains(&ext) {
                continue;
            }

            let path_key = normalize_path_key(path);
            if !seen_paths.insert(path_key.clone()) {
                continue;
            }

            let mtime_epoch = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);

            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();
            let parent_dir = path
                .parent()
                .map(normalize_path_key)
                .unwrap_or_default();

            stats.total_size = stats.total_size.saturating_add(size);
            all_files.push(FileInfo {
                path: path.to_path_buf(),
                path_key,
                name,
                parent_dir,
                extension: ext,
                size,
                mtime_epoch,
                is_network: root_is_network,
                file_id: None,
            });

            if visited % 200 == 0 && last_emit.elapsed().as_millis() >= 180 {
                last_emit = Instant::now();
                let slice = 0.40 / (root_count as f64);
                let base = 0.05 + slice * (root_idx as f64);
                let pct = (base + slice * 0.85).min(0.45);
                on_progress(ScanProgress {
                    phase: "scanning".into(),
                    message: format!("[{}/{}] {}", root_idx + 1, root_count, root_name),
                    percent: pct,
                    visited,
                    files_found: all_files.len(),
                    hashed: 0,
                    total_candidates: 0,
                });
            }
        }
    }

    stats.total_files = all_files.len();
    timing.enumerate_secs = enum_start.elapsed().as_secs_f64();

    if cancel.load(Ordering::Relaxed) {
        timing.total_secs = total_start.elapsed().as_secs_f64();
        return ScanResult {
            groups: Vec::new(),
            stats,
            timing,
            cancelled: true,
        };
    }

    // Phase 2: Size bucketing + NTFS hardlink deduplication (45% -> 52%)
    on_progress(ScanProgress {
        phase: "preparing".into(),
        message: format!("Grouping {} files by size", all_files.len()),
        percent: 0.48,
        visited,
        files_found: all_files.len(),
        hashed: 0,
        total_candidates: 0,
    });

    let mut by_size: HashMap<u64, Vec<FileInfo>> = HashMap::new();
    for f in all_files {
        by_size.entry(f.size).or_default().push(f);
    }

    let mut candidates: Vec<FileInfo> = Vec::new();
    let mut seen_physical_ids: HashSet<(u64, u64)> = HashSet::new();

    for (_size, mut bucket) in by_size {
        if bucket.len() < 2 {
            continue;
        }
        if options.dedupe_hardlinks {
            let mut physical_unique = Vec::with_capacity(bucket.len());
            for mut file in bucket.drain(..) {
                if let Ok(meta) = std::fs::metadata(&file.path) {
                    if let Some(fid) = physical_file_id(&file.path, &meta) {
                        file.file_id = Some(fid);
                        if !seen_physical_ids.insert(fid) {
                            stats.skipped_hardlinks += 1;
                            continue;
                        }
                    }
                }
                physical_unique.push(file);
            }
            if physical_unique.len() >= 2 {
                candidates.extend(physical_unique);
            }
        } else {
            candidates.extend(bucket);
        }
    }

    stats.candidate_files = candidates.len();

    // Phase 3: Hash candidates with cache + bounded parallelism (52% -> 94%)
    let hash_start = Instant::now();
    let mut cache = if options.use_cache {
        HashCache::load_default()
    } else {
        HashCache::default()
    };

    let hash_mode = if options.precise {
        HashMode::Full
    } else {
        HashMode::Turbo
    };

    let mut hashed_buckets: HashMap<String, Vec<FileInfo>> = HashMap::new();
    let mut need_hash: Vec<FileInfo> = Vec::new();

    for file in candidates {
        if let Some(cached) = cache.get_hash(&file.path_key, file.size, file.mtime_epoch, options.precise) {
            hashed_buckets
                .entry(cached.to_string())
                .or_default()
                .push(file);
            stats.cached_files += 1;
        } else {
            need_hash.push(file);
        }
    }

    // Path order for NAS, largest-first for local NTFS
    if any_network {
        need_hash.sort_by(|a, b| a.path_key.cmp(&b.path_key));
    } else {
        need_hash.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.path_key.cmp(&b.path_key)));
    }

    let total_need = need_hash.len();
    stats.newly_hashed_files = total_need;

    let concurrency = if options.concurrency > 0 {
        options.concurrency
    } else if any_network {
        6
    } else {
        std::thread::available_parallelism()
            .map(|n| (n.get() * 2).clamp(4, 24))
            .unwrap_or(8)
    };

    if !need_hash.is_empty() {
        let done_counter = Arc::new(AtomicUsize::new(0));
        let error_counter = Arc::new(AtomicUsize::new(0));
        let progress_cb = Mutex::new(&mut on_progress);
        let last_hash_emit = Mutex::new(Instant::now());
        let cached_base = stats.cached_files;
        let total_candidates = stats.candidate_files.max(1);

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(concurrency)
            .build()
            .expect("failed to create rayon pool");

        let computed: Vec<(FileInfo, Option<String>)> = pool.install(|| {
            need_hash
                .into_par_iter()
                .map(|file| {
                    if cancel.load(Ordering::Relaxed) {
                        return (file, None);
                    }
                    let res = hash_file(&file.path, file.size, file.is_network, hash_mode).ok();
                    if res.is_none() {
                        error_counter.fetch_add(1, Ordering::Relaxed);
                    }
                    let done = done_counter.fetch_add(1, Ordering::Relaxed) + 1;
                    if done % 16 == 0 || done == total_need {
                        if let Ok(mut last) = last_hash_emit.try_lock() {
                            if last.elapsed().as_millis() >= 150 || done == total_need {
                                *last = Instant::now();
                                if let Ok(mut cb) = progress_cb.lock() {
                                    let done_total = cached_base + done;
                                    let frac = (done_total as f64) / (total_candidates as f64);
                                    cb(ScanProgress {
                                        phase: "hashing".into(),
                                        message: format!(
                                            "{}/{} (cached {}, new {})",
                                            done_total, total_candidates, cached_base, done
                                        ),
                                        percent: 0.52 + 0.42 * frac.min(1.0),
                                        visited,
                                        files_found: stats.total_files,
                                        hashed: done_total,
                                        total_candidates,
                                    });
                                }
                            }
                        }
                    }
                    (file, res)
                })
                .collect()
        });

        stats.error_files += error_counter.load(Ordering::Relaxed);

        for (file, digest) in computed {
            if let Some(hash) = digest {
                if options.use_cache {
                    cache.put_hash(
                        file.path_key.clone(),
                        file.size,
                        file.mtime_epoch,
                        hash.clone(),
                        options.precise,
                    );
                }
                hashed_buckets.entry(hash).or_default().push(file);
            }
        }
    }

    timing.hash_secs = hash_start.elapsed().as_secs_f64();

    if options.use_cache && stats.newly_hashed_files > 0 {
        cache.save_default();
    }

    if cancel.load(Ordering::Relaxed) {
        timing.total_secs = total_start.elapsed().as_secs_f64();
        return ScanResult {
            groups: Vec::new(),
            stats,
            timing,
            cancelled: true,
        };
    }

    // Phase 4: Build duplicate groups & sort (94% -> 100%)
    let finalize_start = Instant::now();
    let mut groups: Vec<DuplicateGroup> = Vec::new();
    for (hash, mut files) in hashed_buckets {
        if files.len() < 2 {
            continue;
        }
        sort_for_keep_preference(&mut files);
        let risk = evaluate_purpose_risk(&files);
        let file_size = files[0].size;
        let is_verified = options.precise && risk == PurposeRisk::None;
        let needs_review = risk != PurposeRisk::None;
        groups.push(DuplicateGroup {
            id: Uuid::new_v4().to_string(),
            hash_algorithm: algorithm_from_hash(&hash),
            hash,
            file_size,
            files,
            needs_review,
            is_verified,
            purpose_risk: risk,
        });
    }

    groups.sort_by(|a, b| b.duplicate_size().cmp(&a.duplicate_size()));
    timing.finalize_secs = finalize_start.elapsed().as_secs_f64();
    timing.total_secs = total_start.elapsed().as_secs_f64();

    on_progress(ScanProgress {
        phase: "complete".into(),
        message: format!("Found {} duplicate group(s)", groups.len()),
        percent: 1.0,
        visited,
        files_found: stats.total_files,
        hashed: stats.candidate_files,
        total_candidates: stats.candidate_files,
    });

    ScanResult {
        groups,
        stats,
        timing,
        cancelled: false,
    }
}

/// Full-file verify (`t128f:`) an existing list of duplicate groups.
pub fn verify_groups(groups: Vec<DuplicateGroup>, cancel: &AtomicBool) -> Vec<DuplicateGroup> {
    let mut verified_out = Vec::with_capacity(groups.len());
    for group in groups {
        if cancel.load(Ordering::Relaxed) {
            verified_out.push(group);
            continue;
        }
        if group.is_verified {
            verified_out.push(group);
            continue;
        }
        let mut by_full: HashMap<String, Vec<FileInfo>> = HashMap::new();
        let mut all_ok = true;
        for file in &group.files {
            match hash_file(&file.path, file.size, file.is_network, HashMode::Full) {
                Ok(h) => by_full.entry(h).or_default().push(file.clone()),
                Err(_) => {
                    all_ok = false;
                    break;
                }
            }
        }
        if !all_ok {
            verified_out.push(group);
            continue;
        }
        for (hash, mut files) in by_full {
            if files.len() < 2 {
                continue;
            }
            sort_for_keep_preference(&mut files);
            let risk = evaluate_purpose_risk(&files);
            verified_out.push(DuplicateGroup {
                id: Uuid::new_v4().to_string(),
                hash_algorithm: algorithm_from_hash(&hash),
                hash,
                file_size: files[0].size,
                files,
                needs_review: risk != PurposeRisk::None,
                is_verified: risk == PurposeRisk::None,
                purpose_risk: risk,
            });
        }
    }
    verified_out.sort_by(|a, b| b.duplicate_size().cmp(&a.duplicate_size()));
    verified_out
}
