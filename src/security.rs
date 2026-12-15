use anyhow::{bail, Result};
use colored::Colorize;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Component, Path, PathBuf};

/// Validates an archive entry path against Zip Slip attacks.
/// Rejects `..`, leading `/`, Windows prefixes, and null bytes.
/// Returns a normalized relative `PathBuf` (may be empty if the entry was just `.`).
pub fn validate_safe_path(raw: &Path) -> Result<PathBuf> {
    let raw_str = raw.to_string_lossy();
    if raw_str.contains('\0') {
        bail!("Unsafe path detected (contains null byte): {:?}", raw);
    }

    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::Normal(c) => clean.push(c),
            Component::CurDir => {}
            Component::ParentDir => {
                bail!("Zip Slip attack blocked (contains '..'): {}", raw_str);
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!(
                    "Zip Slip attack blocked (absolute path or prefix): {}",
                    raw_str
                );
            }
        }
    }
    Ok(clean)
}

/// Returns true if the path belongs to OS metadata/junk files
/// such as `__MACOSX`, `.DS_Store`, `Thumbs.db`, `desktop.ini`, or AppleDouble `._*`.
pub fn is_os_junk(path: &Path) -> bool {
    for comp in path.components() {
        if let Component::Normal(os_str) = comp {
            let name = os_str.to_string_lossy();
            if name == "__MACOSX"
                || name.eq_ignore_ascii_case(".DS_Store")
                || name.eq_ignore_ascii_case("Thumbs.db")
                || name.eq_ignore_ascii_case("desktop.ini")
                || name.starts_with("._")
            {
                return true;
            }
        }
    }
    false
}

/// Checks if a file looks like a real executable (ELF binary or `#!` shebang).
fn is_actually_executable(path: &Path) -> bool {
    let mut file = match fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut magic = [0u8; 4];
    let n = match file.read(&mut magic) {
        Ok(n) => n,
        Err(_) => return false,
    };
    if n >= 4 && magic == [0x7f, b'E', b'L', b'F'] {
        return true;
    }
    if n >= 2 && magic[0] == b'#' && magic[1] == b'!' {
        return true;
    }
    false
}

/// Fixes broken permissions typical of Windows/FAT archives (e.g. 0777 on text files).
#[cfg(unix)]
pub fn fix_permissions(path: &Path, is_dir: bool, orig_mode: Option<u32>) {
    use std::os::unix::fs::PermissionsExt;

    if is_dir {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
        return;
    }

    let mut mode = orig_mode.unwrap_or(0o644) & 0o777;
    // Strip group/other write bits (never leave 0777 or 0666)
    mode &= !0o022;

    // If any execute bit is set, verify whether it should actually be executable
    if mode & 0o111 != 0 {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        let known_non_exec = matches!(
            ext.as_str(),
            "txt" | "md" | "markdown" | "json" | "toml" | "yaml" | "yml" | "xml" | "html" | "htm"
                | "css" | "csv" | "tsv" | "log" | "ini" | "conf" | "cfg" | "lock" | "pdf" | "doc"
                | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "png" | "jpg" | "jpeg" | "gif"
                | "svg" | "webp" | "ico" | "mp3" | "mp4" | "wav" | "flac" | "rs" | "c" | "cpp"
                | "h" | "hpp" | "java" | "go" | "ts" | "tsx" | "jsx" | "sql"
        );

        if known_non_exec || !is_actually_executable(path) {
            mode = 0o644;
        } else {
            mode = 0o755;
        }
    } else if mode == 0 {
        mode = 0o644;
    }

    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
pub fn fix_permissions(_path: &Path, _is_dir: bool, _orig_mode: Option<u32>) {}

/// Checks for potential Zip Bombs before extracting.
pub fn check_zip_bomb(
    total_uncompressed: u64,
    archive_size: u64,
    max_mb: u64,
    auto_yes: bool,
) -> Result<()> {
    let max_bytes = max_mb.saturating_mul(1024 * 1024);
    let ratio = if archive_size > 0 {
        total_uncompressed as f64 / archive_size as f64
    } else {
        1.0
    };

    let suspicious_ratio =
        archive_size > 0 && total_uncompressed > 50 * 1024 * 1024 && ratio > 100.0;
    let exceeds_limit = total_uncompressed > max_bytes;

    if !suspicious_ratio && !exceeds_limit {
        return Ok(());
    }

    let msg = format!(
        "Potential Zip Bomb detected: compressed size {}, uncompressed size {} (ratio {:.1}x).",
        format_bytes(archive_size),
        format_bytes(total_uncompressed),
        ratio
    );

    if auto_yes {
        eprintln!("{} {} (--yes active, continuing)", "⚠".yellow(), msg);
        return Ok(());
    }

    if !io::stdin().is_terminal() {
        bail!(
            "{} Pass --yes to confirm extraction or --max-mb to adjust the limit.",
            msg
        );
    }

    eprintln!("{} {}", "⚠ SECURITY WARNING:".red().bold(), msg);
    eprint!("Do you want to continue extracting? [y/N]: ");
    io::stderr().flush()?;

    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let ans = input.trim().to_ascii_lowercase();
    if ans == "y" || ans == "yes" {
        Ok(())
    } else {
        bail!("Extraction cancelled by user due to potential Zip Bomb.");
    }
}

/// Resolves destination path collisions.
/// If `force` is false and `target` already exists, appends ` (1)`, ` (2)`, etc.
pub fn resolve_collision(target: &Path, force: bool) -> PathBuf {
    if force || !target.exists() {
        return target.to_path_buf();
    }

    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "output".to_string());

    // If it's an existing directory or has no extension, append " (n)" to the full name
    let is_dir_like = target.is_dir() || target.extension().is_none();

    for i in 1..10_000 {
        let candidate_name = if is_dir_like {
            format!("{} ({})", file_name, i)
        } else {
            let stem = target
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| file_name.clone());
            let ext = target
                .extension()
                .map(|e| format!(".{}", e.to_string_lossy()))
                .unwrap_or_default();
            format!("{} ({}){}", stem, i, ext)
        };

        let candidate = parent.join(candidate_name);
        if !candidate.exists() {
            return candidate;
        }
    }

    target.to_path_buf()
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} B", bytes)
    } else {
        format!("{:.2} {}", size, UNITS[unit])
    }
}
