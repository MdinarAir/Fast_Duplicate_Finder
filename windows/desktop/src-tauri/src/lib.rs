use finddup_core::report::{
    apply_deletion_plan, build_report, match_plan_to_groups, write_report, ApplyOptions,
    ApplyReport, DeletionPlan, PlanMatchSummary, ReportFormat,
};
use finddup_core::{
    scan_duplicates, verify_groups, DuplicateGroup, ScanOptions, ScanResult,
};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::BufWriter;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, State};

struct AppState {
    cancel: Arc<AtomicBool>,
    last_groups: Mutex<Vec<DuplicateGroup>>,
    last_roots: Mutex<Vec<PathBuf>>,
    last_total_files: Mutex<usize>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            cancel: Arc::new(AtomicBool::new(false)),
            last_groups: Mutex::new(Vec::new()),
            last_roots: Mutex::new(Vec::new()),
            last_total_files: Mutex::new(0),
        }
    }
}

#[tauri::command]
async fn start_scan(
    options: ScanOptions,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<ScanResult, String> {
    state.cancel.store(false, Ordering::SeqCst);
    let cancel = Arc::clone(&state.cancel);
    let roots_copy = options.roots.clone();
    let app_handle = app.clone();

    let result = tauri::async_runtime::spawn_blocking(move || {
        scan_duplicates(&options, &cancel, |progress| {
            let _ = app_handle.emit("scan-progress", &progress);
        })
    })
    .await
    .map_err(|e| e.to_string())?;

    if !result.cancelled {
        if let Ok(mut g) = state.last_groups.lock() {
            *g = result.groups.clone();
        }
        if let Ok(mut r) = state.last_roots.lock() {
            *r = roots_copy;
        }
        if let Ok(mut t) = state.last_total_files.lock() {
            *t = result.stats.total_files;
        }
    }

    Ok(result)
}

#[tauri::command]
fn cancel_scan(state: State<'_, AppState>) {
    state.cancel.store(true, Ordering::SeqCst);
}

#[tauri::command]
async fn verify_group(
    group_id: String,
    state: State<'_, AppState>,
) -> Result<Vec<DuplicateGroup>, String> {
    let target = {
        let guard = state.last_groups.lock().map_err(|e| e.to_string())?;
        guard
            .iter()
            .find(|g| g.id == group_id)
            .cloned()
            .ok_or_else(|| "Group not found".to_string())?
    };

    let cancel = Arc::new(AtomicBool::new(false));
    let verified = tauri::async_runtime::spawn_blocking(move || verify_groups(vec![target], &cancel))
        .await
        .map_err(|e| e.to_string())?;

    let mut guard = state.last_groups.lock().map_err(|e| e.to_string())?;
    guard.retain(|g| g.id != group_id);
    guard.extend(verified);
    guard.sort_by(|a, b| b.duplicate_size().cmp(&a.duplicate_size()));
    Ok(guard.clone())
}

#[tauri::command]
fn export_report(
    format: String,
    destination: String,
    marked_paths: Vec<String>,
    state: State<'_, AppState>,
) -> Result<usize, String> {
    let fmt = match format.to_ascii_lowercase().as_str() {
        "jsonl" => ReportFormat::Jsonl,
        "json" => ReportFormat::Json,
        "csv" => ReportFormat::Csv,
        other => return Err(format!("Unsupported format: {other}")),
    };

    let groups = state.last_groups.lock().map_err(|e| e.to_string())?.clone();
    let roots = state.last_roots.lock().map_err(|e| e.to_string())?.clone();
    let total = *state.last_total_files.lock().map_err(|e| e.to_string())?;
    let marked: HashSet<String> = marked_paths.into_iter().collect();

    let report = build_report(&groups, &marked, &roots, total);
    let file = File::create(&destination).map_err(|e| e.to_string())?;
    write_report(&report, fmt, BufWriter::new(file)).map_err(|e| e.to_string())?;
    Ok(report.groups.len())
}

#[tauri::command]
fn import_deletion_plan(
    plan_path: String,
    state: State<'_, AppState>,
) -> Result<PlanMatchSummary, String> {
    let raw = fs::read(&plan_path).map_err(|e| e.to_string())?;
    let plan: DeletionPlan = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    let groups = state.last_groups.lock().map_err(|e| e.to_string())?;
    Ok(match_plan_to_groups(&plan, &groups))
}

#[tauri::command]
async fn delete_files(
    paths: Vec<String>,
    permanent: bool,
    state: State<'_, AppState>,
) -> Result<(ApplyReport, Vec<DuplicateGroup>), String> {
    let plan = DeletionPlan {
        schema_version: None,
        allow_delete_all_in_group: Some(true),
        items: None,
        delete_paths: Some(paths),
    };
    let opts = ApplyOptions {
        dry_run: false,
        permanent,
        allow_delete_all_in_group: true,
    };

    let apply_report =
        tauri::async_runtime::spawn_blocking(move || apply_deletion_plan(&plan, &opts))
            .await
            .map_err(|e| e.to_string())?;

    let deleted_lower: HashSet<String> = apply_report
        .deleted
        .iter()
        .map(|p| p.to_ascii_lowercase())
        .collect();

    let mut guard = state.last_groups.lock().map_err(|e| e.to_string())?;
    for group in guard.iter_mut() {
        group
            .files
            .retain(|f| !deleted_lower.contains(&f.path_key.to_ascii_lowercase()));
    }
    guard.retain(|g| g.files.len() >= 2);
    guard.sort_by(|a, b| b.duplicate_size().cmp(&a.duplicate_size()));

    Ok((apply_report, guard.clone()))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            start_scan,
            cancel_scan,
            verify_group,
            export_report,
            import_deletion_plan,
            delete_files
        ])
        .run(tauri::generate_context!())
        .expect("error while running Fast Duplicate Finder");
}
