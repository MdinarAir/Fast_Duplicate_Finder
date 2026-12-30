use std::fs::Metadata;
use std::path::{Path, PathBuf};

/// Normalize a path string for stable cross-platform map keys.
pub fn normalize_path_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\UNC\").map(|rest| format!(r"\\{}", rest));
    let clean = match stripped {
        Some(ref s) => s.as_str(),
        None => raw.strip_prefix(r"\\?\").unwrap_or(&raw),
    };
    let trimmed = clean.trim_end_matches(|c| c == '/' || c == '\\');
    #[cfg(windows)]
    {
        if trimmed.is_empty() {
            clean.to_string()
        } else {
            trimmed.to_string()
        }
    }
    #[cfg(not(windows))]
    {
        if trimmed.is_empty() {
            "/".to_string()
        } else {
            trimmed.to_string()
        }
    }
}

/// Convert a Windows path into an extended-length `\\?\` path when needed (>248 chars)
/// so NTFS scans never fail with MAX_PATH errors.
pub fn to_io_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if s.len() >= 248 && !s.starts_with(r"\\?\") {
            if let Some(unc_rest) = s.strip_prefix(r"\\") {
                return PathBuf::from(format!(r"\\?\UNC\{}", unc_rest));
            }
            return PathBuf::from(format!(r"\\?\{}", s));
        }
    }
    path.to_path_buf()
}

/// Detect whether a path is on a network share (UNC `\\server\share`, mapped Windows
/// network drive, or macOS `/Volumes/...`).
pub fn is_network_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    if s.starts_with(r"\\?\UNC\") || (s.starts_with(r"\\") && !s.starts_with(r"\\?\")) {
        return true;
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
        const DRIVE_REMOTE: u32 = 4;

        let clean = s.strip_prefix(r"\\?\").unwrap_or(&s);
        let bytes = clean.as_bytes();
        if bytes.len() >= 2 && bytes[1] == b':' {
            let root = format!("{}:\\", bytes[0] as char);
            let wide: Vec<u16> = std::ffi::OsStr::new(&root)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let drive_type = unsafe { GetDriveTypeW(wide.as_ptr()) };
            return drive_type == DRIVE_REMOTE;
        }
        false
    }

    #[cfg(not(windows))]
    {
        s.starts_with("/Volumes/") && !s.starts_with("/System/Volumes/")
    }
}

/// Returns true if the file is an NTFS cloud-only placeholder (OneDrive Files On-Demand,
/// iCloud Drive, etc.) whose contents are not locally hydrated.
pub fn is_cloud_placeholder(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
        const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
        const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
        let attrs = meta.file_attributes();
        (attrs
            & (FILE_ATTRIBUTE_OFFLINE
                | FILE_ATTRIBUTE_RECALL_ON_OPEN
                | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS))
            != 0
    }

    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

/// Returns true if the entry is hidden (dotfile on Unix, or `FILE_ATTRIBUTE_HIDDEN` on Windows).
pub fn is_hidden(path: &Path, meta: &Metadata) -> bool {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if name.starts_with('.') {
            return true;
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
        return (meta.file_attributes() & FILE_ATTRIBUTE_HIDDEN) != 0;
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

/// Returns true if the entry is a Windows reparse point (junction, symlink, mount point).
pub fn is_reparse_point(meta: &Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Returns a unique physical file identity `(volume_id, file_index)` for hardlink detection.
/// On Windows NTFS, uses `GetFileInformationByHandle` (`dwVolumeSerialNumber`, `nFileIndex`).
/// On Unix, uses `(dev, ino)`.
pub fn physical_file_id(path: &Path, meta: &Metadata) -> Option<(u64, u64)> {
    #[cfg(windows)]
    {
        use std::fs::OpenOptions;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        };

        let _ = meta;
        let io_path = to_io_path(path);
        let file = OpenOptions::new().read(true).open(&io_path).ok()?;
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) };
        if ok == 0 {
            return None;
        }
        // Only track files with >1 hard link, or always return id for O(1) dedupe.
        let vol = info.dwVolumeSerialNumber as u64;
        let idx = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
        Some((vol, idx))
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        Some((meta.dev(), meta.ino()))
    }

    #[cfg(not(any(windows, unix)))]
    {
        let _ = (path, meta);
        None
    }
}

/// Directories that should always be skipped when `skip_system` is enabled
/// (Windows NTFS system folders + NAS metadata/recycle folders).
pub fn is_noise_or_system_dir(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "$recycle.bin"
            | "system volume information"
            | "$windows.~bt"
            | "$windows.~ws"
            | "recovery"
            | "config.msi"
            | "msocache"
            | "@eadir"
            | "#recycle"
            | "@recycle"
            | ".@__thumb"
            | ".spotlight-v100"
            | ".trashes"
            | ".temporaryitems"
            | ".fseventsd"
            | ".documentrevisions-v100"
    )
}
