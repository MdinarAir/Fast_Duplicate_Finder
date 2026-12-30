import { useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { open, save } from "@tauri-apps/plugin-dialog";

interface FileInfo {
  path: string;
  path_key: string;
  name: string;
  parent_dir: string;
  extension: string;
  size: number;
  mtime_epoch: number;
  is_network: boolean;
}

interface DuplicateGroup {
  id: string;
  hash: string;
  hash_algorithm: string;
  file_size: number;
  files: FileInfo[];
  needs_review: boolean;
  is_verified: boolean;
  purpose_risk: string;
}

interface ScanStats {
  total_files: number;
  total_size: number;
  candidate_files: number;
  cached_files: number;
  newly_hashed_files: number;
  skipped_hardlinks: number;
  skipped_cloud_files: number;
  error_files: number;
}

interface ScanTiming {
  enumerate_secs: number;
  hash_secs: number;
  finalize_secs: number;
  total_secs: number;
}

interface ScanResult {
  groups: DuplicateGroup[];
  stats: ScanStats;
  timing: ScanTiming;
  cancelled: boolean;
}

interface ScanProgress {
  phase: string;
  message: string;
  percent: number;
  visited: number;
  files_found: number;
  hashed: number;
  total_candidates: number;
}

interface PlanMatchSummary {
  selected_paths: string[];
  matched_count: number;
  skipped_changed_count: number;
  skipped_not_found_count: number;
  protected_groups_count: number;
}

interface ApplyReport {
  deleted: string[];
  skipped_missing: string[];
  skipped_modified: string[];
  failed: [string, string][];
  freed_bytes: number;
  dry_run: boolean;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx++;
  }
  return `${value.toFixed(2)} ${units[idx]}`;
}

export default function App() {
  const [folders, setFolders] = useState<string[]>([]);
  const [skipCloud, setSkipCloud] = useState(true);
  const [dedupeHardlinks, setDedupeHardlinks] = useState(true);
  const [precise, setPrecise] = useState(false);

  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [filter, setFilter] = useState<"all" | "review">("all");
  const [search, setSearch] = useState("");
  const [statusBanner, setStatusBanner] = useState<string | null>(null);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);

  useEffect(() => {
    const unlistenPromise = listen<ScanProgress>("scan-progress", (event) => {
      setProgress(event.payload);
    });
    return () => {
      unlistenPromise.then((fn) => fn());
    };
  }, []);

  const visibleGroups = useMemo(() => {
    if (!result) return [];
    const q = search.trim().toLowerCase();
    return result.groups.filter((g) => {
      if (filter === "review" && (!g.needs_review || g.is_verified)) return false;
      if (!q) return true;
      return g.files.some((f) => f.path_key.toLowerCase().includes(q));
    });
  }, [result, filter, search]);

  const markedStats = useMemo(() => {
    if (!result) return { count: 0, bytes: 0 };
    let count = 0;
    let bytes = 0;
    for (const g of visibleGroups) {
      for (const f of g.files) {
        if (selected.has(f.path_key)) {
          count += 1;
          bytes += g.file_size;
        }
      }
    }
    return { count, bytes };
  }, [result, visibleGroups, selected]);

  async function addFolders() {
    const picked = await open({
      directory: true,
      multiple: true,
      title: "选择要扫描的 NTFS / NAS 文件夹",
    });
    if (!picked) return;
    const list = Array.isArray(picked) ? picked : [picked];
    setFolders((prev) => Array.from(new Set([...prev, ...list])));
  }

  function removeFolder(path: string) {
    setFolders((prev) => prev.filter((p) => p !== path));
  }

  async function handleStartScan() {
    if (folders.length === 0) return;
    setScanning(true);
    setStatusBanner(null);
    setProgress({
      phase: "initializing",
      message: "准备扫描…",
      percent: 0.02,
      visited: 0,
      files_found: 0,
      hashed: 0,
      total_candidates: 0,
    });
    try {
      const res = await invoke<ScanResult>("start_scan", {
        options: {
          roots: folders,
          skip_cloud_placeholders: skipCloud,
          dedupe_hardlinks: dedupeHardlinks,
          precise,
        },
      });
      setResult(res);
      const defaults = new Set<string>();
      for (const g of res.groups) {
        if (!g.needs_review) {
          g.files.slice(1).forEach((f) => defaults.add(f.path_key));
        }
      }
      setSelected(defaults);
      setExpanded(new Set(res.groups.slice(0, 10).map((g) => g.id)));
    } catch (err) {
      setStatusBanner(`扫描失败：${String(err)}`);
    } finally {
      setScanning(false);
    }
  }

  async function handleCancelScan() {
    await invoke("cancel_scan");
  }

  async function handleExport(format: "jsonl" | "json" | "csv") {
    if (!result) return;
    const dest = await save({
      defaultPath: `finddup-report.${format}`,
      filters: [{ name: format.toUpperCase(), extensions: [format] }],
    });
    if (!dest) return;
    try {
      const count = await invoke<number>("export_report", {
        format,
        destination: dest,
        markedPaths: Array.from(selected),
      });
      setStatusBanner(`已导出 ${count} 组重复文件到 ${dest}`);
    } catch (err) {
      setStatusBanner(`导出失败：${String(err)}`);
    }
  }

  async function handleImportPlan() {
    if (!result) return;
    const file = await open({
      multiple: false,
      filters: [{ name: "AI Deletion Plan (JSON)", extensions: ["json"] }],
    });
    if (!file || Array.isArray(file)) return;
    try {
      const summary = await invoke<PlanMatchSummary>("import_deletion_plan", {
        planPath: file,
      });
      setSelected(new Set(summary.selected_paths));
      setStatusBanner(
        `已应用 AI 清理清单：勾选 ${summary.matched_count} 项（跳过变动 ${summary.skipped_changed_count} · 未找到 ${summary.skipped_not_found_count} · 防全删保护 ${summary.protected_groups_count} 组）`
      );
    } catch (err) {
      setStatusBanner(`导入清单失败：${String(err)}`);
    }
  }

  async function handleVerifyGroup(groupId: string) {
    setVerifyingId(groupId);
    try {
      const nextGroups = await invoke<DuplicateGroup[]>("verify_group", { groupId });
      setResult((prev) => (prev ? { ...prev, groups: nextGroups } : prev));
    } catch (err) {
      setStatusBanner(`精确比对失败：${String(err)}`);
    } finally {
      setVerifyingId(null);
    }
  }

  async function handleCleanup() {
    const paths: string[] = [];
    for (const g of visibleGroups) {
      for (const f of g.files) {
        if (selected.has(f.path_key)) paths.push(f.path_key);
      }
    }
    if (paths.length === 0) return;
    const ok = window.confirm(
      `确认将已勾选的 ${paths.length} 个文件（约 ${formatBytes(markedStats.bytes)}）移入回收站？`
    );
    if (!ok) return;
    try {
      const [report, nextGroups] = await invoke<[ApplyReport, DuplicateGroup[]]>("delete_files", {
        paths,
        permanent: false,
      });
      setResult((prev) => (prev ? { ...prev, groups: nextGroups } : prev));
      const deletedSet = new Set(report.deleted);
      setSelected((prev) => {
        const next = new Set(prev);
        deletedSet.forEach((p) => next.delete(p));
        return next;
      });
      setStatusBanner(
        `清理完成：成功 ${report.deleted.length} 个（释放 ${formatBytes(report.freed_bytes)}），失败 ${report.failed.length} 个`
      );
    } catch (err) {
      setStatusBanner(`清理失败：${String(err)}`);
    }
  }

  function toggleFile(pathKey: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(pathKey)) next.delete(pathKey);
      else next.add(pathKey);
      return next;
    });
  }

  function toggleGroup(id: string) {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <span>Fast Duplicate Finder</span>
          <span className="badge">NTFS</span>
        </div>

        <button className="btn" onClick={addFolders} disabled={scanning}>
          + 添加文件夹 / 盘符
        </button>

        <div className="folder-list">
          {folders.length === 0 ? (
            <div style={{ fontSize: 12, color: "var(--muted)", padding: 6 }}>
              支持本地 NTFS 盘符（D:\、E:\）及 NAS 共享路径（\\NAS\Share）
            </div>
          ) : (
            folders.map((f) => (
              <div className="folder-item" key={f}>
                <span className="folder-path" title={f}>
                  {f}
                </span>
                <button
                  className="btn small"
                  onClick={() => removeFolder(f)}
                  disabled={scanning}
                >
                  ×
                </button>
              </div>
            ))
          )}
        </div>

        <div className="options">
          <label>
            <input
              type="checkbox"
              checked={dedupeHardlinks}
              onChange={(e) => setDedupeHardlinks(e.target.checked)}
              disabled={scanning}
            />
            <span>NTFS 硬链接去重</span>
          </label>
          <label>
            <input
              type="checkbox"
              checked={skipCloud}
              onChange={(e) => setSkipCloud(e.target.checked)}
              disabled={scanning}
            />
            <span>跳过 OneDrive 云端占位</span>
          </label>
          <label>
            <input
              type="checkbox"
              checked={precise}
              onChange={(e) => setPrecise(e.target.checked)}
              disabled={scanning}
            />
            <span>全文精确哈希（更慢）</span>
          </label>
        </div>

        {scanning ? (
          <button className="btn danger" onClick={handleCancelScan}>
            停止扫描
          </button>
        ) : (
          <button
            className="btn primary"
            onClick={handleStartScan}
            disabled={folders.length === 0}
          >
            开始扫描
          </button>
        )}
      </aside>

      <main className="main">
        {statusBanner && (
          <div className="banner">
            <span>{statusBanner}</span>
            <button className="btn small" onClick={() => setStatusBanner(null)}>
              关闭
            </button>
          </div>
        )}

        {scanning ? (
          <div className="center-state">
            <div style={{ fontSize: 16, fontWeight: 600, color: "var(--text)" }}>
              {progress?.phase === "hashing" ? "正在计算文件指纹…" : "正在扫描目录…"}
            </div>
            <div className="progress-track">
              <div
                className="progress-fill"
                style={{ width: `${Math.round((progress?.percent ?? 0) * 100)}%` }}
              />
            </div>
            <div style={{ fontSize: 13 }}>
              {Math.round((progress?.percent ?? 0) * 100)}% · {progress?.message}
            </div>
            <div style={{ fontSize: 12 }}>
              已遍历 {progress?.visited ?? 0} 项 · 有效文件 {progress?.files_found ?? 0}
            </div>
          </div>
        ) : result ? (
          <>
            <div className="topbar">
              <button
                className={`btn small ${filter === "all" ? "primary" : ""}`}
                onClick={() => setFilter("all")}
              >
                全部 ({result.groups.length})
              </button>
              <button
                className={`btn small ${filter === "review" ? "primary" : ""}`}
                onClick={() => setFilter("review")}
              >
                需复核 ({result.groups.filter((g) => g.needs_review && !g.is_verified).length})
              </button>

              <input
                className="search-input"
                placeholder="搜索路径或文件名…"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />

              <button className="btn small" onClick={() => handleExport("jsonl")}>
                导出 JSONL (AI)
              </button>
              <button className="btn small" onClick={() => handleExport("json")}>
                JSON
              </button>
              <button className="btn small" onClick={() => handleExport("csv")}>
                CSV
              </button>
              <button className="btn small" onClick={handleImportPlan}>
                导入 AI 清单
              </button>
              <button
                className="btn danger small"
                disabled={markedStats.count === 0}
                onClick={handleCleanup}
              >
                清理 ({markedStats.count})
              </button>
            </div>

            <div className="metrics">
              <span>
                重复组：<strong>{visibleGroups.length}</strong>
              </span>
              <span>
                已勾选释放：<strong>{formatBytes(markedStats.bytes)}</strong>
              </span>
              <span>
                总扫描：<strong>{result.stats.total_files}</strong> 文件（
                {result.timing.total_secs.toFixed(2)}s）
              </span>
              <span>
                跳过硬链接：<strong>{result.stats.skipped_hardlinks}</strong>
              </span>
              <span>
                跳过云占位：<strong>{result.stats.skipped_cloud_files}</strong>
              </span>
            </div>

            <div className="content">
              {visibleGroups.length === 0 ? (
                <div className="center-state">没有匹配的重复文件组</div>
              ) : (
                visibleGroups.map((group) => {
                  const isOpen = expanded.has(group.id);
                  return (
                    <div className="group-card" key={group.id}>
                      <div className="group-header" onClick={() => toggleGroup(group.id)}>
                        <div className="group-title">
                          <span>{isOpen ? "▾" : "▸"}</span>
                          <span>{group.files[0]?.name ?? "重复组"}</span>
                          <span className="badge">{group.files.length} 份</span>
                          <span style={{ color: "var(--muted)", fontWeight: 400 }}>
                            单份 {formatBytes(group.file_size)}
                          </span>
                          {group.is_verified && <span className="badge ok">已精确比对</span>}
                          {group.purpose_risk !== "none" && (
                            <span className="badge warn">用途风险: {group.purpose_risk}</span>
                          )}
                        </div>
                        <div onClick={(e) => e.stopPropagation()}>
                          {!group.is_verified && (
                            <button
                              className="btn small"
                              disabled={verifyingId === group.id}
                              onClick={() => handleVerifyGroup(group.id)}
                            >
                              {verifyingId === group.id ? "比对中…" : "精确比对"}
                            </button>
                          )}
                        </div>
                      </div>
                      {isOpen && (
                        <div className="group-files">
                          {group.files.map((f, idx) => (
                            <label className="file-row" key={f.path_key}>
                              <input
                                type="checkbox"
                                checked={selected.has(f.path_key)}
                                onChange={() => toggleFile(f.path_key)}
                              />
                              <span className="file-path" title={f.path_key}>
                                {f.path_key}
                              </span>
                              {idx === 0 && !selected.has(f.path_key) && (
                                <span className="badge ok">建议保留</span>
                              )}
                            </label>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </>
        ) : (
          <div className="center-state">
            <div style={{ fontSize: 18, fontWeight: 700, color: "var(--text)" }}>
              Fast Duplicate Finder · Windows NTFS 版
            </div>
            <div>在左侧添加文件夹后点击「开始扫描」，支持导出 JSONL 给 AI Agent 分析并回导清理清单。</div>
          </div>
        )}
      </main>
    </div>
  );
}
