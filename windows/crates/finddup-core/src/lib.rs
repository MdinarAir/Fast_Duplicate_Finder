pub mod cache;
pub mod hasher;
pub mod models;
pub mod ntfs;
pub mod purpose;
pub mod report;
pub mod scanner;

pub use models::{
    DuplicateGroup, FileInfo, PurposeRisk, ScanOptions, ScanProgress, ScanResult, ScanStats,
    ScanTiming,
};
pub use report::{
    ApplyOptions, ApplyReport, DeletionPlan, DeletionPlanItem, DuplicateReport, ReportFormat,
};
pub use scanner::{scan_duplicates, verify_groups};
