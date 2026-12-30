# Fast Duplicate Finder — Windows NTFS Edition (Rust Core + CLI + Tauri Desktop GUI)

## Architecture

- **`crates/finddup-core`**: Cross-platform Rust scanning engine with Windows NTFS-specific safety features:
  - **NTFS hardlink deduplication** (`GetFileInformationByHandle` `(volume_serial, file_index)`)
  - **OneDrive / cloud placeholder protection** (`FILE_ATTRIBUTE_OFFLINE`, `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`)
  - **Extended-length path support** (`\\?\` paths > 260 chars)
  - **Dual-seed xxHash64** (`t128:` turbo sampling & `t128f:` full-file verify) matching the macOS app
  - **Unified AI-Agent report & deletion plan protocol** (`finddup.report.v1` JSONL/JSON/CSV & `finddup.plan.v1`)
- **`crates/finddup-cli`**: Standalone zero-dependency `finddup.exe` CLI for scripting and AI Agent workflows.
- **`desktop/`**: Native Windows desktop GUI powered by **Tauri v2** + `finddup-core`.

## CLI Usage (Windows)

```powershell
# 1. Scan NTFS drives and export JSONL for an AI agent
finddup.exe scan D:\ E:\ --format jsonl --output duplicates.jsonl

# 2. Dry-run an AI-generated deletion plan
finddup.exe apply plan.json

# 3. Execute deletion (moves files to Windows Recycle Bin by default)
finddup.exe apply plan.json --execute
```

## Build on Windows

```powershell
# CLI (single standalone exe)
cd windows
cargo build --release -p finddup-cli
# -> target\release\finddup.exe

# Desktop GUI (Tauri v2)
cd windows\desktop
npm install
npm run tauri build
# -> src-tauri\target\release\bundle\nsis\*.exe
```
