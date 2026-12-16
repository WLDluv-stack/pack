use crate::archive::{
    detect_format, list_entries, normalize_base_name, open_tar_reader, ArchiveFormat,
};
use crate::encoding::{decode_zip_name, repair_mojibake_str};
use crate::inspect::{apply_strip_levels, classify_structure};
use crate::security::{format_bytes, is_os_junk, validate_safe_path};
use anyhow::{bail, Result};
use colored::Colorize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use tar::Archive as TarArchive;
use zip::ZipArchive;

#[derive(Debug)]
enum DiffStatus {
    New { archive_size: u64 },
    Modified { archive_size: u64, local_size: u64 },
    Identical,
}

fn hash_reader<R: Read>(mut reader: R) -> Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), total))
}

fn hash_archive_files(archive_path: &Path, fmt: ArchiveFormat) -> Result<HashMap<PathBuf, (String, u64)>> {
    let mut map = HashMap::new();
    match fmt {
        ArchiveFormat::Zip => {
            let file = File::open(archive_path)?;
            let mut archive = ZipArchive::new(BufReader::new(file))?;
            for i in 0..archive.len() {
                let mut item = archive.by_index(i)?;
                let name = decode_zip_name(item.name_raw());
                if item.is_dir() || name.ends_with('/') {
                    continue;
                }
                if let Ok(safe) = validate_safe_path(Path::new(&name)) {
                    if !safe.as_os_str().is_empty() {
                        let (hash, size) = hash_reader(&mut item)?;
                        map.insert(safe, (hash, size));
                    }
                }
            }
        }
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarBz2
        | ArchiveFormat::TarXz
        | ArchiveFormat::TarZst => {
            let file = File::open(archive_path)?;
            let reader = open_tar_reader(file, fmt)?;
            let mut archive = TarArchive::new(reader);
            for entry_res in archive.entries()? {
                let mut entry = entry_res?;
                if entry.header().entry_type().is_dir() {
                    continue;
                }
                let raw_path = entry.path()?.into_owned();
                let repaired = PathBuf::from(repair_mojibake_str(&raw_path.to_string_lossy()));
                if let Ok(safe) = validate_safe_path(&repaired) {
                    if !safe.as_os_str().is_empty() {
                        let (hash, size) = hash_reader(&mut entry)?;
                        map.insert(safe, (hash, size));
                    }
                }
            }
        }
        ArchiveFormat::SingleGz
        | ArchiveFormat::SingleBz2
        | ArchiveFormat::SingleXz
        | ArchiveFormat::SingleZst => {
            let file = File::open(archive_path)?;
            let reader = open_tar_reader(file, fmt)?;
            let (hash, size) = hash_reader(reader)?;
            let name = PathBuf::from(normalize_base_name(archive_path));
            map.insert(name, (hash, size));
        }
        ArchiveFormat::SevenZip | ArchiveFormat::Rar => {
            bail!("pack diff currently supports .zip, .tar, .tar.gz, .tar.bz2, .tar.xz, and .tar.zst");
        }
    }
    Ok(map)
}

pub fn run_diff(
    archive_path: &Path,
    target_dir: Option<&Path>,
    clean_os: bool,
    wrap: bool,
) -> Result<()> {
    if !archive_path.is_file() {
        bail!("Archive not found: {}", archive_path.display());
    }

    let fmt = detect_format(archive_path)?;
    let entries = list_entries(archive_path)?;
    let plan = classify_structure(&entries, clean_os, wrap);
    let archive_hashes = hash_archive_files(archive_path, fmt)?;

    let base_dir = target_dir.unwrap_or_else(|| Path::new("."));
    let mut dest_root = if plan.wrap_in_folder {
        base_dir.join(normalize_base_name(archive_path))
    } else {
        base_dir.to_path_buf()
    };

    let mut extra_strip = 0usize;
    if !plan.wrap_in_folder && target_dir.is_some() {
        let mut root_names = std::collections::HashSet::new();
        for k in archive_hashes.keys() {
            if clean_os && is_os_junk(k) {
                continue;
            }
            if let Some(r) = apply_strip_levels(k, plan.strip_levels) {
                if let Some(std::path::Component::Normal(first)) = r.components().next() {
                    root_names.insert(first.to_string_lossy().to_string());
                }
            }
        }
        if root_names.len() == 1 {
            let single_root = root_names.into_iter().next().unwrap();
            if !dest_root.join(&single_root).exists()
                && dest_root
                    .file_name()
                    .map(|n| n.to_string_lossy() == single_root)
                    .unwrap_or(false)
            {
                extra_strip = 1;
                dest_root = base_dir.to_path_buf();
            }
        }
    }

    let mut new_count = 0usize;
    let mut mod_count = 0usize;
    let mut id_count = 0usize;

    let mut items: Vec<(PathBuf, DiffStatus)> = Vec::new();

    let mut sorted_keys: Vec<&PathBuf> = archive_hashes.keys().collect();
    sorted_keys.sort();

    for safe in sorted_keys {
        if clean_os && is_os_junk(safe) {
            continue;
        }
        let rel = match apply_strip_levels(safe, plan.strip_levels + extra_strip) {
            Some(r) if !r.as_os_str().is_empty() => r,
            _ => continue,
        };
        let local_path = dest_root.join(&rel);
        let (arch_hash, arch_size) = &archive_hashes[safe];

        let status = if local_path.is_file() {
            let f = File::open(&local_path)?;
            let (local_hash, local_size) = hash_reader(BufReader::new(f))?;
            if &local_hash == arch_hash {
                id_count += 1;
                DiffStatus::Identical
            } else {
                mod_count += 1;
                DiffStatus::Modified {
                    archive_size: *arch_size,
                    local_size,
                }
            }
        } else {
            new_count += 1;
            DiffStatus::New {
                archive_size: *arch_size,
            }
        };

        items.push((rel, status));
    }

    println!(
        "{} Comparing {} against {}",
        "⇄".cyan().bold(),
        archive_path.display().to_string().bold(),
        dest_root.display().to_string().cyan()
    );

    for (rel, status) in &items {
        match status {
            DiffStatus::New { archive_size } => {
                println!(
                    "  {} {} ({})",
                    "+ NEW     ".green().bold(),
                    rel.display(),
                    format_bytes(*archive_size).dimmed()
                );
            }
            DiffStatus::Modified {
                archive_size,
                local_size,
            } => {
                println!(
                    "  {} {} (local: {} → archive: {})",
                    "~ MODIFIED".yellow().bold(),
                    rel.display(),
                    format_bytes(*local_size).dimmed(),
                    format_bytes(*archive_size).dimmed()
                );
            }
            DiffStatus::Identical => {
                println!(
                    "  {} {}",
                    "= SAME    ".dimmed(),
                    rel.display().to_string().dimmed()
                );
            }
        }
    }

    println!(
        "\nSummary: {} new, {} modified, {} identical",
        new_count.to_string().green().bold(),
        mod_count.to_string().yellow().bold(),
        id_count.to_string().dimmed()
    );

    Ok(())
}
