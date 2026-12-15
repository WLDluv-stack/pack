use crate::inspect::{apply_strip_levels, StructureKind, StructurePlan};
use crate::security::{fix_permissions, is_os_junk, resolve_collision, validate_safe_path};
use anyhow::{bail, Context, Result};
use bzip2::read::BzDecoder;
use flate2::read::GzDecoder;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use tar::Archive as TarArchive;
use tempfile::TempDir;
use walkdir::WalkDir;
use xz2::read::XzDecoder;
use zip::ZipArchive;
use zstd::stream::read::Decoder as ZstdDecoder;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    Zip,
    Tar,
    TarGz,
    TarBz2,
    TarXz,
    TarZst,
    SevenZip,
    Rar,
}

#[derive(Debug, Clone)]
pub struct ArchiveEntry {
    pub path: PathBuf,
    pub is_dir: bool,
    pub uncompressed_size: u64,
    pub compressed_size: Option<u64>,
    #[allow(dead_code)]
    pub mode: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct ExtractionReport {
    pub archive: PathBuf,
    pub destination: PathBuf,
    pub files_extracted: usize,
    pub kind: StructureKind,
}

const COMPOUND_EXTS: &[&str] = &[
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".tar.zst",
    ".tar.zstd",
    ".tgz",
    ".tbz2",
    ".tbz",
    ".txz",
    ".tzst",
    ".zip",
    ".tar",
    ".7z",
    ".rar",
];

/// Strips compound archive extensions (`.tar.gz`, `.tar.xz`, `.zip`, etc.)
/// to produce a clean folder name.
pub fn normalize_base_name(path: &Path) -> String {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "archive".to_string());

    let lower = file_name.to_ascii_lowercase();
    for ext in COMPOUND_EXTS {
        if lower.ends_with(ext) && file_name.len() > ext.len() {
            return file_name[..file_name.len() - ext.len()].to_string();
        }
    }

    path.file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or(file_name)
}

pub fn detect_format(path: &Path) -> Result<ArchiveFormat> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    if name.ends_with(".zip") {
        Ok(ArchiveFormat::Zip)
    } else if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        Ok(ArchiveFormat::TarGz)
    } else if name.ends_with(".tar.bz2") || name.ends_with(".tbz2") || name.ends_with(".tbz") {
        Ok(ArchiveFormat::TarBz2)
    } else if name.ends_with(".tar.xz") || name.ends_with(".txz") {
        Ok(ArchiveFormat::TarXz)
    } else if name.ends_with(".tar.zst") || name.ends_with(".tar.zstd") || name.ends_with(".tzst") {
        Ok(ArchiveFormat::TarZst)
    } else if name.ends_with(".tar") {
        Ok(ArchiveFormat::Tar)
    } else if name.ends_with(".7z") {
        Ok(ArchiveFormat::SevenZip)
    } else if name.ends_with(".rar") {
        Ok(ArchiveFormat::Rar)
    } else {
        bail!("Unsupported archive format: {}", path.display());
    }
}

pub fn is_supported_archive(path: &Path) -> bool {
    detect_format(path).is_ok()
}

/// Checks if an external binary (like `7z` or `unrar`) is available in `PATH`.
pub fn which_bin(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let full = dir.join(name);
        if full.is_file() {
            return Some(full);
        }
    }
    None
}

/// Unified reader: returns the list of internal entries without extracting anything.
pub fn list_entries(path: &Path) -> Result<Vec<ArchiveEntry>> {
    let fmt = detect_format(path)?;
    match fmt {
        ArchiveFormat::Zip => list_zip_entries(path),
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarBz2
        | ArchiveFormat::TarXz
        | ArchiveFormat::TarZst => list_tar_entries(path, fmt),
        ArchiveFormat::SevenZip | ArchiveFormat::Rar => list_7z_entries(path, fmt),
    }
}

fn list_zip_entries(path: &Path) -> Result<Vec<ArchiveEntry>> {
    let file = File::open(path).with_context(|| format!("Failed to open {}", path.display()))?;
    let mut archive = ZipArchive::new(BufReader::new(file))
        .with_context(|| format!("Invalid ZIP archive: {}", path.display()))?;

    let mut entries = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        let item = archive.by_index(i)?;
        let is_dir = item.is_dir() || item.name().ends_with('/');
        entries.push(ArchiveEntry {
            path: PathBuf::from(item.name()),
            is_dir,
            uncompressed_size: item.size(),
            compressed_size: Some(item.compressed_size()),
            mode: item.unix_mode(),
        });
    }
    Ok(entries)
}

fn open_tar_reader<'a>(file: File, fmt: ArchiveFormat) -> Result<Box<dyn Read + 'a>> {
    let buf = BufReader::new(file);
    let reader: Box<dyn Read> = match fmt {
        ArchiveFormat::Tar => Box::new(buf),
        ArchiveFormat::TarGz => Box::new(GzDecoder::new(buf)),
        ArchiveFormat::TarBz2 => Box::new(BzDecoder::new(buf)),
        ArchiveFormat::TarXz => Box::new(XzDecoder::new(buf)),
        ArchiveFormat::TarZst => Box::new(ZstdDecoder::new(buf)?),
        _ => unreachable!(),
    };
    Ok(reader)
}

fn list_tar_entries(path: &Path, fmt: ArchiveFormat) -> Result<Vec<ArchiveEntry>> {
    let file = File::open(path).with_context(|| format!("Failed to open {}", path.display()))?;
    let reader = open_tar_reader(file, fmt)?;
    let mut archive = TarArchive::new(reader);

    let mut entries = Vec::new();
    for entry_res in archive.entries()? {
        let entry = entry_res?;
        let entry_path = entry.path()?.into_owned();
        let header = entry.header();
        let is_dir = header.entry_type().is_dir();
        let size = header.size().unwrap_or(0);
        let mode = header.mode().ok();
        entries.push(ArchiveEntry {
            path: entry_path,
            is_dir,
            uncompressed_size: size,
            compressed_size: None,
            mode,
        });
    }
    Ok(entries)
}

fn list_7z_entries(path: &Path, fmt: ArchiveFormat) -> Result<Vec<ArchiveEntry>> {
    if which_bin("7z").is_some() {
        let output = Command::new("7z")
            .arg("l")
            .arg("-slt")
            .arg(path)
            .output()
            .with_context(|| "Failed to run '7z l -slt'")?;
        if !output.status.success() {
            bail!(
                "7z failed listing {}: {}",
                path.display(),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        return parse_7z_slt(&String::from_utf8_lossy(&output.stdout));
    }

    if fmt == ArchiveFormat::Rar && which_bin("unrar").is_some() {
        let output = Command::new("unrar")
            .arg("lb")
            .arg(path)
            .output()
            .with_context(|| "Failed to run 'unrar lb'")?;
        if !output.status.success() {
            bail!(
                "unrar failed listing {}: {}",
                path.display(),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let mut entries = Vec::new();
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                let is_dir = trimmed.ends_with('/') || trimmed.ends_with('\\');
                entries.push(ArchiveEntry {
                    path: PathBuf::from(trimmed.replace('\\', "/")),
                    is_dir,
                    uncompressed_size: 0,
                    compressed_size: None,
                    mode: None,
                });
            }
        }
        return Ok(entries);
    }

    bail!(
        "To read {} you need '7z' (p7zip) or 'unrar' installed in your PATH.",
        path.display()
    );
}

fn parse_7z_slt(stdout: &str) -> Result<Vec<ArchiveEntry>> {
    let mut entries = Vec::new();
    let mut in_entries = false;

    let mut cur_path: Option<String> = None;
    let mut cur_size: u64 = 0;
    let mut cur_packed: Option<u64> = None;
    let mut cur_is_dir = false;

    let flush_entry = |entries: &mut Vec<ArchiveEntry>,
                       cur_path: &mut Option<String>,
                       cur_size: &mut u64,
                       cur_packed: &mut Option<u64>,
                       cur_is_dir: &mut bool| {
        if let Some(p) = cur_path.take() {
            entries.push(ArchiveEntry {
                path: PathBuf::from(p.replace('\\', "/")),
                is_dir: *cur_is_dir,
                uncompressed_size: *cur_size,
                compressed_size: *cur_packed,
                mode: None,
            });
        }
        *cur_size = 0;
        *cur_packed = None;
        *cur_is_dir = false;
    };

    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed == "----------" {
            in_entries = true;
            continue;
        }
        if !in_entries {
            continue;
        }
        if trimmed.is_empty() {
            flush_entry(
                &mut entries,
                &mut cur_path,
                &mut cur_size,
                &mut cur_packed,
                &mut cur_is_dir,
            );
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(" = ") {
            match k {
                "Path" => cur_path = Some(v.to_string()),
                "Size" => cur_size = v.parse().unwrap_or(0),
                "Packed Size" => cur_packed = v.parse().ok(),
                "Folder" => cur_is_dir = v == "+",
                "Attributes" if v.starts_with('D') => cur_is_dir = true,
                _ => {}
            }
        }
    }
    flush_entry(
        &mut entries,
        &mut cur_path,
        &mut cur_size,
        &mut cur_packed,
        &mut cur_is_dir,
    );

    Ok(entries)
}

/// Computes the target path mapping for entries, handling `--wrap` and collision resolution.
struct DestMapper {
    dest_root: PathBuf,
    strip_levels: usize,
    root_remap: Option<(String, String)>,
    display_destination: PathBuf,
}

impl DestMapper {
    fn new(
        archive_path: &Path,
        entries: &[ArchiveEntry],
        plan: &StructurePlan,
        base_output_dir: &Path,
        force: bool,
        clean_os: bool,
    ) -> Result<Self> {
        if plan.wrap_in_folder {
            let base_name = normalize_base_name(archive_path);
            let target = resolve_collision(&base_output_dir.join(&base_name), force);
            fs::create_dir_all(&target)?;
            return Ok(Self {
                display_destination: target.clone(),
                dest_root: target,
                strip_levels: plan.strip_levels,
                root_remap: None,
            });
        }

        // Not wrapping: find the single top-level entry after stripping
        let mut first_comps: HashSet<String> = HashSet::new();
        for e in entries {
            let safe = match validate_safe_path(&e.path) {
                Ok(p) if !p.as_os_str().is_empty() => p,
                _ => continue,
            };
            if clean_os && is_os_junk(&safe) {
                continue;
            }
            if let Some(stripped) = apply_strip_levels(&safe, plan.strip_levels) {
                if let Some(Component::Normal(first)) = stripped.components().next() {
                    first_comps.insert(first.to_string_lossy().to_string());
                }
            }
        }

        if first_comps.len() == 1 {
            let orig = first_comps.into_iter().next().unwrap();
            let candidate = base_output_dir.join(&orig);
            let resolved = resolve_collision(&candidate, force);
            let resolved_name = resolved
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| orig.clone());

            let remap = if resolved_name != orig {
                Some((orig, resolved_name))
            } else {
                None
            };

            return Ok(Self {
                dest_root: base_output_dir.to_path_buf(),
                strip_levels: plan.strip_levels,
                root_remap: remap,
                display_destination: resolved,
            });
        }

        Ok(Self {
            dest_root: base_output_dir.to_path_buf(),
            strip_levels: plan.strip_levels,
            root_remap: None,
            display_destination: base_output_dir.to_path_buf(),
        })
    }

    fn map_path(&self, safe_entry_path: &Path) -> Option<PathBuf> {
        let stripped = apply_strip_levels(safe_entry_path, self.strip_levels)?;
        if stripped.as_os_str().is_empty() {
            return None;
        }
        let mut final_rel = PathBuf::new();
        let mut comps = stripped.components();
        if let Some(first) = comps.next() {
            if let Some((orig, renamed)) = &self.root_remap {
                if first.as_os_str().to_string_lossy() == *orig {
                    final_rel.push(renamed);
                } else {
                    final_rel.push(first.as_os_str());
                }
            } else {
                final_rel.push(first.as_os_str());
            }
            for c in comps {
                final_rel.push(c.as_os_str());
            }
        }
        Some(self.dest_root.join(final_rel))
    }
}

pub fn extract_archive(
    archive_path: &Path,
    entries: &[ArchiveEntry],
    plan: &StructurePlan,
    base_output_dir: &Path,
    selected_paths: Option<&HashSet<PathBuf>>,
    force: bool,
    clean_os: bool,
    fix_perms: bool,
) -> Result<ExtractionReport> {
    let fmt = detect_format(archive_path)?;
    // Validate zip symlinks upfront, before creating the destination or
    // extracting anything, so an unsafe link aborts atomically.
    if fmt == ArchiveFormat::Zip {
        validate_zip_symlinks(archive_path)?;
    }
    fs::create_dir_all(base_output_dir)?;
    let mapper = DestMapper::new(archive_path, entries, plan, base_output_dir, force, clean_os)?;

    let files_extracted = match fmt {
        ArchiveFormat::Zip => extract_zip(
            archive_path,
            &mapper,
            selected_paths,
            clean_os,
            fix_perms,
        )?,
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarBz2
        | ArchiveFormat::TarXz
        | ArchiveFormat::TarZst => extract_tar(
            archive_path,
            fmt,
            &mapper,
            selected_paths,
            clean_os,
            fix_perms,
        )?,
        ArchiveFormat::SevenZip | ArchiveFormat::Rar => extract_external(
            archive_path,
            fmt,
            &mapper,
            selected_paths,
            clean_os,
            fix_perms,
        )?,
    };

    Ok(ExtractionReport {
        archive: archive_path.to_path_buf(),
        destination: mapper.display_destination,
        files_extracted,
        kind: plan.kind.clone(),
    })
}

fn should_skip_entry(
    raw_path: &Path,
    selected_paths: Option<&HashSet<PathBuf>>,
    clean_os: bool,
) -> Result<Option<PathBuf>> {
    let safe = validate_safe_path(raw_path)?;
    if safe.as_os_str().is_empty() {
        return Ok(None);
    }
    if clean_os && is_os_junk(&safe) {
        return Ok(None);
    }
    if let Some(sel) = selected_paths {
        if !sel.contains(&safe) {
            return Ok(None);
        }
    }
    Ok(Some(safe))
}

/// Returns true if a unix mode describes a symbolic link (file type 0o120000).
fn is_symlink_mode(mode: Option<u32>) -> bool {
    mode.map(|m| m & 0o170000 == 0o120000).unwrap_or(false)
}

/// Checks every symlink entry in a zip before anything is extracted.
/// Mirrors the tar handling: a link pointing to an absolute path or
/// containing `..` aborts the whole extraction; safe links are simply
/// never recreated (see `extract_zip`).
fn validate_zip_symlinks(archive_path: &Path) -> Result<()> {
    let file = File::open(archive_path)?;
    let mut archive = ZipArchive::new(BufReader::new(file))?;

    for i in 0..archive.len() {
        let mut item = archive.by_index(i)?;
        if !is_symlink_mode(item.unix_mode()) {
            continue;
        }
        let raw_path = PathBuf::from(item.name());
        // The link target is the entry content. Cap the read: a real
        // symlink target is a path, never megabytes of data.
        let mut target_bytes = Vec::new();
        item.by_ref()
            .take(64 * 1024)
            .read_to_end(&mut target_bytes)?;
        let link_target = PathBuf::from(String::from_utf8_lossy(&target_bytes).into_owned());
        if validate_safe_path(&link_target).is_err() {
            bail!(
                "Unsafe link blocked in {}: {:?} -> {:?}",
                archive_path.display(),
                raw_path,
                link_target
            );
        }
    }

    Ok(())
}

fn extract_zip(
    archive_path: &Path,
    mapper: &DestMapper,
    selected_paths: Option<&HashSet<PathBuf>>,
    clean_os: bool,
    fix_perms: bool,
) -> Result<usize> {
    let file = File::open(archive_path)?;
    let mut archive = ZipArchive::new(BufReader::new(file))?;
    let mut count = 0usize;

    for i in 0..archive.len() {
        let mut item = archive.by_index(i)?;
        let raw_path = PathBuf::from(item.name());
        let is_dir = item.is_dir() || item.name().ends_with('/');
        let orig_mode = item.unix_mode();

        let safe = match should_skip_entry(&raw_path, selected_paths, clean_os)? {
            Some(s) => s,
            None => continue,
        };

        // Never recreate symlinks (same as tar): safe links were already
        // validated upfront, unsafe ones aborted the extraction. Entries
        // below the link path (link/file.txt) still extract normally,
        // creating a real directory in its place.
        if is_symlink_mode(orig_mode) {
            continue;
        }

        let target = match mapper.map_path(&safe) {
            Some(t) => t,
            None => continue,
        };

        if is_dir {
            fs::create_dir_all(&target)?;
            if fix_perms {
                fix_permissions(&target, true, orig_mode);
            }
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = File::create(&target)?;
            io::copy(&mut item, &mut out)?;
            drop(out);
            if fix_perms {
                fix_permissions(&target, false, orig_mode);
            }
            count += 1;
        }
    }

    Ok(count)
}

fn extract_tar(
    archive_path: &Path,
    fmt: ArchiveFormat,
    mapper: &DestMapper,
    selected_paths: Option<&HashSet<PathBuf>>,
    clean_os: bool,
    fix_perms: bool,
) -> Result<usize> {
    let file = File::open(archive_path)?;
    let reader = open_tar_reader(file, fmt)?;
    let mut archive = TarArchive::new(reader);
    let mut count = 0usize;

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let raw_path = entry.path()?.into_owned();
        let entry_type = entry.header().entry_type();
        let is_dir = entry_type.is_dir();
        let orig_mode = entry.header().mode().ok();

        // Skip symlinks/hardlinks pointing outside or unsafe
        if entry_type.is_symlink() || entry_type.is_hard_link() {
            if let Ok(Some(link_target)) = entry.link_name() {
                if validate_safe_path(&link_target).is_err() {
                    bail!(
                        "Unsafe link blocked in {}: {:?} -> {:?}",
                        archive_path.display(),
                        raw_path,
                        link_target
                    );
                }
            }
            continue;
        }

        let safe = match should_skip_entry(&raw_path, selected_paths, clean_os)? {
            Some(s) => s,
            None => continue,
        };

        let target = match mapper.map_path(&safe) {
            Some(t) => t,
            None => continue,
        };

        if is_dir {
            fs::create_dir_all(&target)?;
            if fix_perms {
                fix_permissions(&target, true, orig_mode);
            }
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = File::create(&target)?;
            io::copy(&mut entry, &mut out)?;
            drop(out);
            if fix_perms {
                fix_permissions(&target, false, orig_mode);
            }
            count += 1;
        }
    }

    Ok(count)
}

fn extract_external(
    archive_path: &Path,
    fmt: ArchiveFormat,
    mapper: &DestMapper,
    selected_paths: Option<&HashSet<PathBuf>>,
    clean_os: bool,
    fix_perms: bool,
) -> Result<usize> {
    let tmp = TempDir::new()?;
    let tmp_path = tmp.path();

    if which_bin("7z").is_some() {
        let status = Command::new("7z")
            .arg("x")
            .arg("-y")
            .arg(format!("-o{}", tmp_path.display()))
            .arg(archive_path)
            .output()?;
        if !status.status.success() {
            bail!(
                "7z failed extracting {}: {}",
                archive_path.display(),
                String::from_utf8_lossy(&status.stderr)
            );
        }
    } else if fmt == ArchiveFormat::Rar && which_bin("unrar").is_some() {
        let status = Command::new("unrar")
            .arg("x")
            .arg("-y")
            .arg(archive_path)
            .arg(tmp_path)
            .output()?;
        if !status.status.success() {
            bail!(
                "unrar failed extracting {}: {}",
                archive_path.display(),
                String::from_utf8_lossy(&status.stderr)
            );
        }
    } else {
        bail!(
            "Neither '7z' nor 'unrar' was found to extract {}",
            archive_path.display()
        );
    }

    let mut count = 0usize;
    let mut mode_map: HashMap<PathBuf, Option<u32>> = HashMap::new();
    let _ = &mut mode_map;

    for walk_res in WalkDir::new(tmp_path).min_depth(1) {
        let dent = walk_res?;
        let rel = dent.path().strip_prefix(tmp_path)?;
        let is_dir = dent.file_type().is_dir();

        let safe = match should_skip_entry(rel, selected_paths, clean_os)? {
            Some(s) => s,
            None => continue,
        };

        let target = match mapper.map_path(&safe) {
            Some(t) => t,
            None => continue,
        };

        if is_dir {
            fs::create_dir_all(&target)?;
            if fix_perms {
                fix_permissions(&target, true, None);
            }
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(dent.path(), &target)?;
            if fix_perms {
                fix_permissions(&target, false, None);
            }
            count += 1;
        }
    }

    Ok(count)
}
