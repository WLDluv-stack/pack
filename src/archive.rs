use crate::encoding::{decode_zip_name, repair_mojibake_str};
use crate::progress::{Progress, ProgressReader};
use crate::inspect::{apply_strip_levels, StructureKind, StructurePlan};
use crate::security::{fix_permissions, is_os_junk, resolve_collision, validate_safe_path};
use crate::undo::UndoRecord;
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
    SingleGz,
    SingleBz2,
    SingleXz,
    SingleZst,
    SevenZip,
    Rar,
}

pub struct ExtractOptions<'a> {
    pub archive_path: &'a Path,
    pub entries: &'a [ArchiveEntry],
    pub plan: &'a StructurePlan,
    pub base_output_dir: &'a Path,
    pub selected_paths: Option<&'a HashSet<PathBuf>>,
    pub force: bool,
    pub clean_os: bool,
    pub fix_perms: bool,
    pub no_progress: bool,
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
    pub undo_record: UndoRecord,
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
    ".apk",
    ".jar",
    ".whl",
    ".epub",
    ".docx",
    ".odt",
    ".xlsx",
    ".pptx",
    ".xpi",
    ".vsix",
    ".nupkg",
    ".gz",
    ".bz2",
    ".xz",
    ".zst",
];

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

fn is_tar_stream(path: &Path, kind: ArchiveFormat) -> bool {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return true,
    };
    let mut reader = match open_tar_reader(file, kind) {
        Ok(r) => r,
        Err(_) => return true,
    };
    let mut header = [0u8; 512];
    let mut total = 0;
    while total < 512 {
        match reader.read(&mut header[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(_) => return false,
        }
    }
    if total >= 262 && &header[257..262] == b"ustar" {
        return true;
    }

    if total == 512 {
        let stored = std::str::from_utf8(&header[148..156])
            .ok()
            .and_then(|s| u32::from_str_radix(s.trim_matches(|c: char| c == '\0' || c == ' '), 8).ok());
        if let Some(expected) = stored {
            let sum: u32 = header
                .iter()
                .enumerate()
                .map(|(i, &b)| if (148..156).contains(&i) { 32 } else { b as u32 })
                .sum();
            return sum == expected;
        }
    }
    false
}

fn detect_format_by_magic(path: &Path) -> Option<ArchiveFormat> {
    let mut f = File::open(path).ok()?;
    let mut buf = [0u8; 265];
    let n = f.read(&mut buf).ok()?;
    if n >= 4
        && (buf[..4] == [0x50, 0x4B, 0x03, 0x04]
            || buf[..4] == [0x50, 0x4B, 0x05, 0x06]
            || buf[..4] == [0x50, 0x4B, 0x07, 0x08])
    {
        return Some(ArchiveFormat::Zip);
    }
    if n >= 6 && buf[..6] == [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
        return Some(if is_tar_stream(path, ArchiveFormat::TarXz) {
            ArchiveFormat::TarXz
        } else {
            ArchiveFormat::SingleXz
        });
    }
    if n >= 4 && buf[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        return Some(if is_tar_stream(path, ArchiveFormat::TarZst) {
            ArchiveFormat::TarZst
        } else {
            ArchiveFormat::SingleZst
        });
    }
    if n >= 3 && buf[..3] == [0x42, 0x5A, 0x68] {
        return Some(if is_tar_stream(path, ArchiveFormat::TarBz2) {
            ArchiveFormat::TarBz2
        } else {
            ArchiveFormat::SingleBz2
        });
    }
    if n >= 2 && buf[..2] == [0x1F, 0x8B] {
        return Some(if is_tar_stream(path, ArchiveFormat::TarGz) {
            ArchiveFormat::TarGz
        } else {
            ArchiveFormat::SingleGz
        });
    }
    if n >= 6 && buf[..6] == [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] {
        return Some(ArchiveFormat::SevenZip);
    }
    if n >= 6 && buf[..6] == [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07] {
        return Some(ArchiveFormat::Rar);
    }
    if n >= 262 && &buf[257..262] == b"ustar" {
        return Some(ArchiveFormat::Tar);
    }
    None
}

pub fn detect_format(path: &Path) -> Result<ArchiveFormat> {
    if path.is_file() {
        if let Some(fmt) = detect_format_by_magic(path) {
            return Ok(fmt);
        }
    }

    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    if name.ends_with(".zip")
        || name.ends_with(".apk")
        || name.ends_with(".jar")
        || name.ends_with(".whl")
        || name.ends_with(".epub")
        || name.ends_with(".docx")
        || name.ends_with(".odt")
        || name.ends_with(".xlsx")
        || name.ends_with(".pptx")
        || name.ends_with(".xpi")
        || name.ends_with(".vsix")
        || name.ends_with(".nupkg")
    {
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
    } else if name.ends_with(".gz") {
        Ok(ArchiveFormat::SingleGz)
    } else if name.ends_with(".bz2") {
        Ok(ArchiveFormat::SingleBz2)
    } else if name.ends_with(".xz") {
        Ok(ArchiveFormat::SingleXz)
    } else if name.ends_with(".zst") {
        Ok(ArchiveFormat::SingleZst)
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

pub fn list_entries(path: &Path) -> Result<Vec<ArchiveEntry>> {
    let fmt = detect_format(path)?;
    match fmt {
        ArchiveFormat::Zip => list_zip_entries(path),
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarBz2
        | ArchiveFormat::TarXz
        | ArchiveFormat::TarZst => list_tar_entries(path, fmt),
        ArchiveFormat::SingleGz
        | ArchiveFormat::SingleBz2
        | ArchiveFormat::SingleXz
        | ArchiveFormat::SingleZst => {
            let out_name = normalize_base_name(path);
            let comp_size = fs::metadata(path).map(|m| m.len()).ok();
            Ok(vec![ArchiveEntry {
                path: PathBuf::from(out_name),
                is_dir: false,
                uncompressed_size: comp_size.unwrap_or(0),
                compressed_size: comp_size,
                mode: None,
            }])
        }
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
        let decoded_name = decode_zip_name(item.name_raw());
        let is_dir = item.is_dir() || decoded_name.ends_with('/');
        entries.push(ArchiveEntry {
            path: PathBuf::from(decoded_name),
            is_dir,
            uncompressed_size: item.size(),
            compressed_size: Some(item.compressed_size()),
            mode: item.unix_mode(),
        });
    }
    Ok(entries)
}

pub fn open_tar_reader<'a>(file: File, fmt: ArchiveFormat) -> Result<Box<dyn Read + 'a>> {
    let buf = BufReader::new(file);
    let reader: Box<dyn Read> = match fmt {
        ArchiveFormat::Tar => Box::new(buf),
        ArchiveFormat::TarGz | ArchiveFormat::SingleGz => Box::new(GzDecoder::new(buf)),
        ArchiveFormat::TarBz2 | ArchiveFormat::SingleBz2 => Box::new(BzDecoder::new(buf)),
        ArchiveFormat::TarXz | ArchiveFormat::SingleXz => Box::new(XzDecoder::new(buf)),
        ArchiveFormat::TarZst | ArchiveFormat::SingleZst => Box::new(ZstdDecoder::new(buf)?),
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
        let entry_path = PathBuf::from(repair_mojibake_str(&entry.path()?.to_string_lossy()));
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
                path: PathBuf::from(repair_mojibake_str(&p.replace('\\', "/"))),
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
            return Ok(Self {
                display_destination: target.clone(),
                dest_root: target,
                strip_levels: plan.strip_levels,
                root_remap: None,
            });
        }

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

fn ensure_dir_tracked(dir: &Path, undo: &mut UndoRecord) -> Result<()> {
    if dir.as_os_str().is_empty() || dir.exists() {
        return Ok(());
    }

    let mut missing = Vec::new();
    let mut cur = Some(dir);
    while let Some(p) = cur {
        if p.as_os_str().is_empty() || p.exists() {
            break;
        }
        missing.push(p.to_path_buf());
        cur = p.parent();
    }
    fs::create_dir_all(dir)?;
    for p in missing.into_iter().rev() {
        undo.created_dirs.push(p);
    }
    Ok(())
}

pub fn preview_destination(
    archive_path: &Path,
    entries: &[ArchiveEntry],
    plan: &StructurePlan,
    base_output_dir: &Path,
    force: bool,
    clean_os: bool,
) -> Result<PathBuf> {
    let mapper = DestMapper::new(archive_path, entries, plan, base_output_dir, force, clean_os)?;
    Ok(mapper.display_destination)
}

pub fn extract_archive(opts: ExtractOptions<'_>) -> Result<ExtractionReport> {
    let fmt = detect_format(opts.archive_path)?;
    if fmt == ArchiveFormat::Zip {
        validate_zip_symlinks(opts.archive_path)?;
    }
    fs::create_dir_all(opts.base_output_dir)?;
    let mapper = DestMapper::new(
        opts.archive_path,
        opts.entries,
        opts.plan,
        opts.base_output_dir,
        opts.force,
        opts.clean_os,
    )?;
    let mut undo = UndoRecord {
        archive: opts.archive_path.to_path_buf(),
        ..Default::default()
    };
    if opts.plan.wrap_in_folder {
        ensure_dir_tracked(&mapper.dest_root, &mut undo)?;
    }

    let progress = if matches!(
        fmt,
        ArchiveFormat::SingleGz
            | ArchiveFormat::SingleBz2
            | ArchiveFormat::SingleXz
            | ArchiveFormat::SingleZst
    ) {
        let approx = fs::metadata(opts.archive_path).map(|m| m.len()).unwrap_or(0);
        Progress::unknown_total("Extracting", approx, opts.no_progress)
    } else {
        let total: u64 = opts
            .entries
            .iter()
            .filter(|e| !e.is_dir && !is_symlink_mode(e.mode))
            .filter(|e| match validate_safe_path(&e.path) {
                Ok(safe) => {
                    !(opts.clean_os && is_os_junk(&safe))
                        && opts
                            .selected_paths
                            .map(|sel| sel.contains(&safe))
                            .unwrap_or(true)
                }
                Err(_) => false,
            })
            .map(|e| e.uncompressed_size)
            .fold(0u64, |acc, x| acc.saturating_add(x));
        Progress::new("Extracting", total, opts.no_progress)
    };

    let files_extracted = match fmt {
        ArchiveFormat::Zip => extract_zip(
            opts.archive_path,
            &mapper,
            opts.selected_paths,
            opts.clean_os,
            opts.fix_perms,
            &mut undo,
            &progress,
        )?,
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarBz2
        | ArchiveFormat::TarXz
        | ArchiveFormat::TarZst => extract_tar(
            opts.archive_path,
            fmt,
            &mapper,
            opts.selected_paths,
            opts.clean_os,
            opts.fix_perms,
            &mut undo,
            &progress,
        )?,
        ArchiveFormat::SingleGz
        | ArchiveFormat::SingleBz2
        | ArchiveFormat::SingleXz
        | ArchiveFormat::SingleZst => extract_single_compressed(
            opts.archive_path,
            fmt,
            &mapper,
            opts.selected_paths,
            opts.clean_os,
            opts.fix_perms,
            &mut undo,
            &progress,
        )?,
        ArchiveFormat::SevenZip | ArchiveFormat::Rar => extract_external(
            opts.archive_path,
            fmt,
            &mapper,
            opts.selected_paths,
            opts.clean_os,
            opts.fix_perms,
            &mut undo,
            &progress,
        )?,
    };
    progress.finish();

    Ok(ExtractionReport {
        archive: opts.archive_path.to_path_buf(),
        destination: mapper.display_destination,
        files_extracted,
        kind: opts.plan.kind.clone(),
        undo_record: undo,
    })
}

fn extract_single_compressed(
    archive_path: &Path,
    fmt: ArchiveFormat,
    mapper: &DestMapper,
    selected_paths: Option<&HashSet<PathBuf>>,
    clean_os: bool,
    fix_perms: bool,
    undo: &mut UndoRecord,
    progress: &Progress,
) -> Result<usize> {
    let out_name = PathBuf::from(normalize_base_name(archive_path));
    let safe = match should_skip_entry(&out_name, selected_paths, clean_os)? {
        Some(s) => s,
        None => return Ok(0),
    };
    let target = match mapper.map_path(&safe) {
        Some(t) => t,
        None => return Ok(0),
    };
    if let Some(parent) = target.parent() {
        ensure_dir_tracked(parent, undo)?;
    }
    let file = File::open(archive_path)?;
    let reader = open_tar_reader(file, fmt)?;
    let mut reader = ProgressReader::new(reader, progress);
    let mut out = File::create(&target)?;
    io::copy(&mut reader, &mut out)?;
    drop(out);
    if fix_perms {
        fix_permissions(&target, false, None);
    }
    undo.created_files.push(target);
    Ok(1)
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

fn is_symlink_mode(mode: Option<u32>) -> bool {
    mode.map(|m| m & 0o170000 == 0o120000).unwrap_or(false)
}

fn validate_zip_symlinks(archive_path: &Path) -> Result<()> {
    let file = File::open(archive_path)?;
    let mut archive = ZipArchive::new(BufReader::new(file))?;

    for i in 0..archive.len() {
        let mut item = archive.by_index(i)?;
        if !is_symlink_mode(item.unix_mode()) {
            continue;
        }
        let raw_path = PathBuf::from(decode_zip_name(item.name_raw()));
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
    undo: &mut UndoRecord,
    progress: &Progress,
) -> Result<usize> {
    let file = File::open(archive_path)?;
    let mut archive = ZipArchive::new(BufReader::new(file))?;
    let mut count = 0usize;

    for i in 0..archive.len() {
        let mut item = archive.by_index(i)?;
        let decoded = decode_zip_name(item.name_raw());
        let is_dir = item.is_dir() || decoded.ends_with('/');
        let raw_path = PathBuf::from(decoded);
        let orig_mode = item.unix_mode();

        let safe = match should_skip_entry(&raw_path, selected_paths, clean_os)? {
            Some(s) => s,
            None => continue,
        };

        if is_symlink_mode(orig_mode) {
            continue;
        }

        let target = match mapper.map_path(&safe) {
            Some(t) => t,
            None => continue,
        };

        if is_dir {
            ensure_dir_tracked(&target, undo)?;
            if fix_perms {
                fix_permissions(&target, true, orig_mode);
            }
        } else {
            if let Some(parent) = target.parent() {
                ensure_dir_tracked(parent, undo)?;
            }
            let mut out = File::create(&target)?;
            let mut reader = ProgressReader::new(&mut item, progress);
            io::copy(&mut reader, &mut out)?;
            drop(out);
            if fix_perms {
                fix_permissions(&target, false, orig_mode);
            }
            undo.created_files.push(target);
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
    undo: &mut UndoRecord,
    progress: &Progress,
) -> Result<usize> {
    let file = File::open(archive_path)?;
    let reader = open_tar_reader(file, fmt)?;
    let mut archive = TarArchive::new(reader);
    let mut count = 0usize;

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let raw_path = PathBuf::from(repair_mojibake_str(&entry.path()?.to_string_lossy()));
        let entry_type = entry.header().entry_type();
        let is_dir = entry_type.is_dir();
        let orig_mode = entry.header().mode().ok();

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
            ensure_dir_tracked(&target, undo)?;
            if fix_perms {
                fix_permissions(&target, true, orig_mode);
            }
        } else {
            if let Some(parent) = target.parent() {
                ensure_dir_tracked(parent, undo)?;
            }
            let mut out = File::create(&target)?;
            let mut reader = ProgressReader::new(&mut entry, progress);
            io::copy(&mut reader, &mut out)?;
            drop(out);
            if fix_perms {
                fix_permissions(&target, false, orig_mode);
            }
            undo.created_files.push(target);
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
    undo: &mut UndoRecord,
    progress: &Progress,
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
            ensure_dir_tracked(&target, undo)?;
            if fix_perms {
                fix_permissions(&target, true, None);
            }
        } else {
            if let Some(parent) = target.parent() {
                ensure_dir_tracked(parent, undo)?;
            }
            let src = File::open(dent.path())?;
            let mut reader = ProgressReader::new(src, progress);
            let mut out = File::create(&target)?;
            io::copy(&mut reader, &mut out)?;
            drop(out);
            if fix_perms {
                fix_permissions(&target, false, None);
            }
            undo.created_files.push(target);
            count += 1;
        }
    }

    Ok(count)
}
