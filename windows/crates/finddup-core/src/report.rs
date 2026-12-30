use crate::models::{DuplicateGroup, PurposeRisk};
use crate::ntfs::{normalize_path_key, to_io_path};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub const REPORT_SCHEMA_VERSION: &str = "finddup.report.v1";
pub const PLAN_SCHEMA_VERSION: &str = "finddup.plan.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Jsonl,
    Json,
    Csv,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateReport {
    pub schema_version: String,
    pub generated_at: String,
    pub platform: String,
    pub scan_roots: Vec<String>,
    pub total_files_scanned: usize,
    pub summary: DuplicateReportSummary,
    pub groups: Vec<DuplicateReportGroup>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateReportSummary {
    pub group_count: usize,
    pub duplicate_file_count: usize,
    pub reclaimable_bytes: u64,
    pub marked_for_delete_count: usize,
    pub marked_reclaimable_bytes: u64,
    pub unverified_group_count: usize,
    pub purpose_risk_group_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateReportGroup {
    pub group_id: String,
    pub hash: String,
    pub hash_algorithm: String,
    pub is_verified: bool,
    pub needs_review: bool,
    pub file_size: u64,
    pub duplicate_count: usize,
    pub reclaimable_bytes: u64,
    pub is_package_group: bool,
    pub purpose_risk: String,
    pub files: Vec<DuplicateReportFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateReportFile {
    pub path: String,
    pub name: String,
    pub parent_dir: String,
    pub extension: String,
    pub size: u64,
    pub mtime_iso: String,
    pub mtime_epoch: i64,
    pub is_network: bool,
    pub is_package: bool,
    pub suggested_action: String,
    pub user_marked_for_delete: bool,
}

#[derive(Serialize)]
struct JsonlMeta<'a> {
    record_type: &'static str,
    schema_version: &'a str,
    generated_at: &'a str,
    platform: &'a str,
    scan_roots: &'a [String],
    total_files_scanned: usize,
    summary: &'a DuplicateReportSummary,
}

#[derive(Serialize)]
struct JsonlGroup<'a> {
    record_type: &'static str,
    group: &'a DuplicateReportGroup,
}

pub fn build_report(
    groups: &[DuplicateGroup],
    marked_paths: &HashSet<String>,
    scan_roots: &[PathBuf],
    total_files_scanned: usize,
) -> DuplicateReport {
    let mut duplicate_file_count = 0usize;
    let mut reclaimable_bytes = 0u64;
    let mut marked_for_delete_count = 0usize;
    let mut marked_reclaimable_bytes = 0u64;
    let mut unverified_group_count = 0usize;
    let mut purpose_risk_group_count = 0usize;

    let mut report_groups = Vec::with_capacity(groups.len());

    for group in groups {
        if group.needs_review && !group.is_verified {
            unverified_group_count += 1;
        }
        if group.purpose_risk != PurposeRisk::None {
            purpose_risk_group_count += 1;
        }
        duplicate_file_count += group.files.len();
        reclaimable_bytes = reclaimable_bytes.saturating_add(group.duplicate_size());

        let mut report_files = Vec::with_capacity(group.files.len());
        for (idx, file) in group.files.iter().enumerate() {
            let marked = marked_paths.contains(&file.path_key);
            if marked {
                marked_for_delete_count += 1;
                marked_reclaimable_bytes = marked_reclaimable_bytes.saturating_add(group.file_size);
            }
            let suggested = if group.purpose_risk != PurposeRisk::None {
                "review"
            } else if idx == 0 {
                "keep"
            } else {
                "delete"
            };
            let mtime_iso = DateTime::<Utc>::from_timestamp(file.mtime_epoch, 0)
                .map(|dt| dt.to_rfc3339())
                .unwrap_or_else(|| "1970-01-01T00:00:00Z".into());

            report_files.push(DuplicateReportFile {
                path: file.path_key.clone(),
                name: file.name.clone(),
                parent_dir: file.parent_dir.clone(),
                extension: file.extension.clone(),
                size: file.size,
                mtime_iso,
                mtime_epoch: file.mtime_epoch,
                is_network: file.is_network,
                is_package: false,
                suggested_action: suggested.into(),
                user_marked_for_delete: marked,
            });
        }

        report_groups.push(DuplicateReportGroup {
            group_id: group.id.clone(),
            hash: group.hash.clone(),
            hash_algorithm: group.hash_algorithm.clone(),
            is_verified: group.is_verified,
            needs_review: group.needs_review,
            file_size: group.file_size,
            duplicate_count: group.files.len(),
            reclaimable_bytes: group.duplicate_size(),
            is_package_group: false,
            purpose_risk: group.purpose_risk.as_str().into(),
            files: report_files,
        });
    }

    let platform = if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    };

    DuplicateReport {
        schema_version: REPORT_SCHEMA_VERSION.into(),
        generated_at: Utc::now().to_rfc3339(),
        platform: platform.into(),
        scan_roots: scan_roots.iter().map(|p| normalize_path_key(p)).collect(),
        total_files_scanned,
        summary: DuplicateReportSummary {
            group_count: report_groups.len(),
            duplicate_file_count,
            reclaimable_bytes,
            marked_for_delete_count,
            marked_reclaimable_bytes,
            unverified_group_count,
            purpose_risk_group_count,
        },
        groups: report_groups,
    }
}

pub fn write_report<W: Write>(
    report: &DuplicateReport,
    format: ReportFormat,
    mut writer: W,
) -> std::io::Result<()> {
    match format {
        ReportFormat::Json => {
            serde_json::to_writer_pretty(&mut writer, report)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
            writer.write_all(b"\n")
        }
        ReportFormat::Jsonl => {
            let meta = JsonlMeta {
                record_type: "meta",
                schema_version: &report.schema_version,
                generated_at: &report.generated_at,
                platform: &report.platform,
                scan_roots: &report.scan_roots,
                total_files_scanned: report.total_files_scanned,
                summary: &report.summary,
            };
            serde_json::to_writer(&mut writer, &meta)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
            writer.write_all(b"\n")?;
            for group in &report.groups {
                let rec = JsonlGroup {
                    record_type: "group",
                    group,
                };
                serde_json::to_writer(&mut writer, &rec)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
                writer.write_all(b"\n")?;
            }
            Ok(())
        }
        ReportFormat::Csv => {
            // UTF-8 BOM for Excel CJK compatibility
            writer.write_all(&[0xEF, 0xBB, 0xBF])?;
            writeln!(
                writer,
                "group_id,hash,hash_algorithm,is_verified,purpose_risk,file_size,suggested_action,user_marked_for_delete,mtime_iso,path"
            )?;
            for g in &report.groups {
                for f in &g.files {
                    writeln!(
                        writer,
                        "{},{},{},{},{},{},{},{},{},{}",
                        csv_escape(&g.group_id),
                        csv_escape(&g.hash),
                        csv_escape(&g.hash_algorithm),
                        g.is_verified,
                        csv_escape(&g.purpose_risk),
                        g.file_size,
                        csv_escape(&f.suggested_action),
                        f.user_marked_for_delete,
                        csv_escape(&f.mtime_iso),
                        csv_escape(&f.path),
                    )?;
                }
            }
            Ok(())
        }
    }
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

// MARK: - AI Deletion Plan (finddup.plan.v1)

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeletionPlan {
    #[serde(default)]
    pub schema_version: Option<String>,
    #[serde(default)]
    pub allow_delete_all_in_group: Option<bool>,
    #[serde(default)]
    pub items: Option<Vec<DeletionPlanItem>>,
    #[serde(default)]
    pub delete_paths: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeletionPlanItem {
    pub path: String,
    #[serde(default)]
    pub expected_size: Option<u64>,
    #[serde(default)]
    pub expected_mtime_epoch: Option<i64>,
    #[serde(default)]
    pub reason: Option<String>,
}

impl DeletionPlan {
    pub fn resolved_items(&self) -> Vec<DeletionPlanItem> {
        let mut out = self.items.clone().unwrap_or_default();
        if let Some(paths) = &self.delete_paths {
            for p in paths {
                out.push(DeletionPlanItem {
                    path: p.clone(),
                    expected_size: None,
                    expected_mtime_epoch: None,
                    reason: None,
                });
            }
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct ApplyOptions {
    pub dry_run: bool,
    pub permanent: bool,
    pub allow_delete_all_in_group: bool,
}

impl Default for ApplyOptions {
    fn default() -> Self {
        Self {
            dry_run: true,
            permanent: false,
            allow_delete_all_in_group: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApplyReport {
    pub deleted: Vec<String>,
    pub skipped_missing: Vec<String>,
    pub skipped_modified: Vec<String>,
    pub failed: Vec<(String, String)>,
    pub freed_bytes: u64,
    pub dry_run: bool,
}

/// Safely apply an AI-generated deletion plan against the live filesystem.
/// Verifies `expected_size` and `expected_mtime_epoch` before deleting, and uses
/// Windows Recycle Bin / macOS Trash unless `options.permanent` is true.
pub fn apply_deletion_plan(plan: &DeletionPlan, options: &ApplyOptions) -> ApplyReport {
    let mut report = ApplyReport {
        dry_run: options.dry_run,
        ..Default::default()
    };
    let mut seen = HashSet::new();

    for item in plan.resolved_items() {
        let path = PathBuf::from(&item.path);
        let key = normalize_path_key(&path);
        if !seen.insert(key.clone()) {
            continue;
        }
        let io_path = to_io_path(&path);
        let meta = match fs::metadata(&io_path) {
            Ok(m) => m,
            Err(_) => {
                report.skipped_missing.push(item.path);
                continue;
            }
        };
        if let Some(expected_size) = item.expected_size {
            if meta.len() != expected_size {
                report.skipped_modified.push(item.path);
                continue;
            }
        }
        if let Some(expected_mtime) = item.expected_mtime_epoch {
            let actual_mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            if actual_mtime != expected_mtime {
                report.skipped_modified.push(item.path);
                continue;
            }
        }

        let size = meta.len();
        if options.dry_run {
            report.deleted.push(item.path);
            report.freed_bytes = report.freed_bytes.saturating_add(size);
            continue;
        }

        let res = if options.permanent {
            fs::remove_file(&io_path).map_err(|e| e.to_string())
        } else {
            trash::delete(&path)
                .or_else(|_| fs::remove_file(&io_path).map_err(|e| trash::Error::Unknown {
                    description: e.to_string(),
                }))
                .map_err(|e| e.to_string())
        };

        match res {
            Ok(()) => {
                report.deleted.push(item.path);
                report.freed_bytes = report.freed_bytes.saturating_add(size);
            }
            Err(err) => {
                report.failed.push((item.path, err));
            }
        }
    }

    report
}

/// Match a deletion plan against in-memory scan groups (for GUI selection preview).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlanMatchSummary {
    pub selected_paths: Vec<String>,
    pub matched_count: usize,
    pub skipped_changed_count: usize,
    pub skipped_not_found_count: usize,
    pub protected_groups_count: usize,
}

pub fn match_plan_to_groups(plan: &DeletionPlan, groups: &[DuplicateGroup]) -> PlanMatchSummary {
    let mut index: HashMap<String, (usize, u64, i64)> = HashMap::new();
    for (gi, g) in groups.iter().enumerate() {
        for f in &g.files {
            index.insert(f.path_key.to_ascii_lowercase(), (gi, f.size, f.mtime_epoch));
        }
    }

    let mut summary = PlanMatchSummary::default();
    let mut by_group: HashMap<usize, Vec<String>> = HashMap::new();
    let mut seen = HashSet::new();

    for item in plan.resolved_items() {
        let key = normalize_path_key(Path::new(&item.path));
        let lookup = key.to_ascii_lowercase();
        if !seen.insert(lookup.clone()) {
            continue;
        }
        let Some(&(gi, size, mtime)) = index.get(&lookup) else {
            summary.skipped_not_found_count += 1;
            continue;
        };
        if let Some(exp_size) = item.expected_size {
            if exp_size != size {
                summary.skipped_changed_count += 1;
                continue;
            }
        }
        if let Some(exp_mtime) = item.expected_mtime_epoch {
            if exp_mtime != mtime {
                summary.skipped_changed_count += 1;
                continue;
            }
        }
        by_group.entry(gi).or_default().push(key);
    }

    let allow_all = plan.allow_delete_all_in_group.unwrap_or(false);
    for (gi, matched) in by_group {
        let group = &groups[gi];
        if !allow_all && matched.len() >= group.files.len() {
            summary.protected_groups_count += 1;
            let keep_lower = group
                .files
                .first()
                .map(|f| f.path_key.to_ascii_lowercase())
                .unwrap_or_default();
            for p in matched {
                if p.to_ascii_lowercase() != keep_lower {
                    summary.selected_paths.push(p);
                    summary.matched_count += 1;
                }
            }
        } else {
            for p in matched {
                summary.selected_paths.push(p);
                summary.matched_count += 1;
            }
        }
    }

    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::FileInfo;

    #[test]
    fn report_jsonl_and_plan_safety_rail() {
        let a = FileInfo {
            path: PathBuf::from(r"C:\Archive\doc.pdf"),
            path_key: r"C:\Archive\doc.pdf".into(),
            name: "doc.pdf".into(),
            parent_dir: r"C:\Archive".into(),
            extension: "pdf".into(),
            size: 4096,
            mtime_epoch: 1_700_000_000,
            is_network: false,
            file_id: None,
        };
        let b = FileInfo {
            path: PathBuf::from(r"C:\Downloads\doc.pdf"),
            path_key: r"C:\Downloads\doc.pdf".into(),
            name: "doc.pdf".into(),
            parent_dir: r"C:\Downloads".into(),
            extension: "pdf".into(),
            size: 4096,
            mtime_epoch: 1_700_000_000,
            is_network: false,
            file_id: None,
        };
        let group = DuplicateGroup {
            id: "g1".into(),
            hash: "t128:00000000000000000000000000000001".into(),
            hash_algorithm: "t128".into(),
            file_size: 4096,
            files: vec![a, b],
            needs_review: false,
            is_verified: false,
            purpose_risk: PurposeRisk::None,
        };

        let mut marked = HashSet::new();
        marked.insert(r"C:\Downloads\doc.pdf".into());
        let report = build_report(&[group.clone()], &marked, &[PathBuf::from(r"C:\")], 10);
        let mut buf = Vec::new();
        write_report(&report, ReportFormat::Jsonl, &mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert_eq!(text.lines().count(), 2);

        let plan = DeletionPlan {
            schema_version: Some(PLAN_SCHEMA_VERSION.into()),
            allow_delete_all_in_group: None,
            items: None,
            delete_paths: Some(vec![
                r"C:\Archive\doc.pdf".into(),
                r"C:\Downloads\doc.pdf".into(),
            ]),
        };
        let summary = match_plan_to_groups(&plan, &[group]);
        assert_eq!(summary.protected_groups_count, 1);
        assert_eq!(summary.matched_count, 1);
        assert_eq!(summary.selected_paths, vec![r"C:\Downloads\doc.pdf"]);
    }
}
