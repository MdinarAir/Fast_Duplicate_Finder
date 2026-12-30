use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileInfo {
    pub path: PathBuf,
    pub path_key: String,
    pub name: String,
    pub parent_dir: String,
    pub extension: String,
    pub size: u64,
    pub mtime_epoch: i64,
    pub is_network: bool,
    /// NTFS (volume_serial, file_index) or Unix (dev, ino) for hardlink deduplication.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_id: Option<(u64, u64)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PurposeRisk {
    None,
    LocaleVariants,
    MultiProductRole,
    PackageShell,
    DifferentNames,
}

impl PurposeRisk {
    pub fn as_str(&self) -> &'static str {
        match self {
            PurposeRisk::None => "none",
            PurposeRisk::LocaleVariants => "locale_variants",
            PurposeRisk::MultiProductRole => "multi_product_role",
            PurposeRisk::PackageShell => "package_shell",
            PurposeRisk::DifferentNames => "different_names",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub id: String,
    pub hash: String,
    pub hash_algorithm: String,
    pub file_size: u64,
    pub files: Vec<FileInfo>,
    pub needs_review: bool,
    pub is_verified: bool,
    pub purpose_risk: PurposeRisk,
}

impl DuplicateGroup {
    pub fn duplicate_size(&self) -> u64 {
        if self.files.len() <= 1 {
            0
        } else {
            self.file_size.saturating_mul((self.files.len() - 1) as u64)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOptions {
    pub roots: Vec<PathBuf>,
    #[serde(default = "default_min_size_bytes")]
    pub min_size_bytes: u64,
    #[serde(default = "default_max_size_bytes")]
    pub max_size_bytes: u64,
    #[serde(default = "default_true")]
    pub skip_hidden: bool,
    #[serde(default = "default_true")]
    pub skip_system: bool,
    /// Skip OneDrive / iCloud cloud-only placeholder files so scanning never triggers downloads.
    #[serde(default = "default_true")]
    pub skip_cloud_placeholders: bool,
    /// Deduplicate NTFS/Unix hardlinks pointing to the same physical file.
    #[serde(default = "default_true")]
    pub dedupe_hardlinks: bool,
    #[serde(default = "default_excluded_extensions")]
    pub excluded_extensions: Vec<String>,
    /// Use full-file dual xxHash64 (`t128f:`) instead of fast multi-point sampling (`t128:`).
    #[serde(default)]
    pub precise: bool,
    /// Optional concurrency override (0 = auto based on local vs network).
    #[serde(default)]
    pub concurrency: usize,
    /// Enable on-disk incremental hash cache.
    #[serde(default = "default_true")]
    pub use_cache: bool,
}

fn default_min_size_bytes() -> u64 {
    1024 // 1 KB
}

fn default_max_size_bytes() -> u64 {
    50 * 1024 * 1024 * 1024 // 50 GB
}

fn default_true() -> bool {
    true
}

fn default_excluded_extensions() -> Vec<String> {
    vec!["tmp".into(), "cache".into(), "log".into()]
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            min_size_bytes: default_min_size_bytes(),
            max_size_bytes: default_max_size_bytes(),
            skip_hidden: true,
            skip_system: true,
            skip_cloud_placeholders: true,
            dedupe_hardlinks: true,
            excluded_extensions: default_excluded_extensions(),
            precise: false,
            concurrency: 0,
            use_cache: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanStats {
    pub total_files: usize,
    pub total_size: u64,
    pub candidate_files: usize,
    pub cached_files: usize,
    pub newly_hashed_files: usize,
    pub skipped_hardlinks: usize,
    pub skipped_cloud_files: usize,
    pub error_files: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanTiming {
    pub enumerate_secs: f64,
    pub hash_secs: f64,
    pub finalize_secs: f64,
    pub total_secs: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub phase: String,
    pub message: String,
    pub percent: f64,
    pub visited: usize,
    pub files_found: usize,
    pub hashed: usize,
    pub total_candidates: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub groups: Vec<DuplicateGroup>,
    pub stats: ScanStats,
    pub timing: ScanTiming,
    pub cancelled: bool,
}
