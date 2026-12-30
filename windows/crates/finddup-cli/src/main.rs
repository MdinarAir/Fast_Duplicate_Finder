use clap::{Parser, Subcommand, ValueEnum};
use finddup_core::report::{
    apply_deletion_plan, build_report, write_report, ApplyOptions, DeletionPlan, ReportFormat,
};
use finddup_core::{scan_duplicates, ScanOptions};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufWriter};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

#[derive(Parser)]
#[command(
    name = "finddup",
    version,
    about = "Fast Duplicate Finder CLI (Windows NTFS / NAS / AI-agent workflow)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormatArg {
    Jsonl,
    Json,
    Csv,
}

impl From<OutputFormatArg> for ReportFormat {
    fn from(v: OutputFormatArg) -> Self {
        match v {
            OutputFormatArg::Jsonl => ReportFormat::Jsonl,
            OutputFormatArg::Json => ReportFormat::Json,
            OutputFormatArg::Csv => ReportFormat::Csv,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Scan one or more folders/drives (NTFS / SMB / NAS) and emit a duplicate report.
    Scan {
        /// Folders or drive roots to scan (e.g. D:\Photos E:\Backup \\NAS\Media)
        #[arg(required = true)]
        roots: Vec<PathBuf>,

        /// Output report format (jsonl is recommended for AI agents on large libraries)
        #[arg(short, long, value_enum, default_value_t = OutputFormatArg::Jsonl)]
        format: OutputFormatArg,

        /// Destination file path (omit to write to stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Minimum file size in KiB
        #[arg(long, default_value_t = 1)]
        min_kb: u64,

        /// Use full-file dual xxHash64 instead of fast multi-point sampling
        #[arg(long)]
        precise: bool,

        /// Disable incremental on-disk hash cache
        #[arg(long)]
        no_cache: bool,

        /// Include hidden files and folders
        #[arg(long)]
        include_hidden: bool,

        /// Override hashing worker concurrency (0 = auto)
        #[arg(long, default_value_t = 0)]
        concurrency: usize,
    },

    /// Safely apply an AI-agent-generated deletion plan (finddup.plan.v1 JSON).
    Apply {
        /// Path to deletion plan JSON file
        plan: PathBuf,

        /// Actually delete files (omit for safe dry-run preview)
        #[arg(long)]
        execute: bool,

        /// Permanently delete instead of moving to Recycle Bin / Trash
        #[arg(long)]
        permanent: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan {
            roots,
            format,
            output,
            min_kb,
            precise,
            no_cache,
            include_hidden,
            concurrency,
        } => {
            let options = ScanOptions {
                roots: roots.clone(),
                min_size_bytes: min_kb.saturating_mul(1024),
                skip_hidden: !include_hidden,
                precise,
                use_cache: !no_cache,
                concurrency,
                ..ScanOptions::default()
            };

            let cancel = AtomicBool::new(false);
            let result = scan_duplicates(&options, &cancel, |p| {
                eprintln!(
                    "[{:>5.1}%] {}: {} (visited {}, files {})",
                    p.percent * 100.0,
                    p.phase,
                    p.message,
                    p.visited,
                    p.files_found
                );
            });

            // Default marks: non-keep copies except purpose-risk groups
            let mut marked = HashSet::new();
            for group in &result.groups {
                if !group.needs_review {
                    for file in group.files.iter().skip(1) {
                        marked.insert(file.path_key.clone());
                    }
                }
            }

            let report = build_report(&result.groups, &marked, &roots, result.stats.total_files);
            let fmt: ReportFormat = format.into();

            let write_res = match &output {
                Some(path) => File::create(path)
                    .map(BufWriter::new)
                    .and_then(|w| write_report(&report, fmt, w)),
                None => {
                    let stdout = io::stdout();
                    write_report(&report, fmt, BufWriter::new(stdout.lock()))
                }
            };

            if let Err(err) = write_res {
                eprintln!("error: failed to write report: {err}");
                std::process::exit(1);
            }

            eprintln!(
                "Done in {:.2}s · {} files · {} duplicate group(s) · {:.2} MB reclaimable · skipped hardlinks: {}, cloud stubs: {}, errors: {}",
                result.timing.total_secs,
                result.stats.total_files,
                report.summary.group_count,
                (report.summary.reclaimable_bytes as f64) / (1024.0 * 1024.0),
                result.stats.skipped_hardlinks,
                result.stats.skipped_cloud_files,
                result.stats.error_files
            );
        }

        Commands::Apply {
            plan,
            execute,
            permanent,
        } => {
            let raw = match fs::read(&plan) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!("error: cannot read plan file {}: {err}", plan.display());
                    std::process::exit(1);
                }
            };
            let parsed: DeletionPlan = match serde_json::from_slice(&raw) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("error: invalid plan JSON: {err}");
                    std::process::exit(1);
                }
            };
            let opts = ApplyOptions {
                dry_run: !execute,
                permanent,
                allow_delete_all_in_group: parsed.allow_delete_all_in_group.unwrap_or(false),
            };
            let report = apply_deletion_plan(&parsed, &opts);
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
            if !report.failed.is_empty() {
                std::process::exit(2);
            }
        }
    }
}
