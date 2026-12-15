use crate::archive::{detect_format, ArchiveFormat};
use crate::security::{format_bytes, is_os_junk};
use anyhow::{bail, Context, Result};
use bzip2::write::BzEncoder;
use bzip2::Compression as BzCompression;
use colored::Colorize;
use flate2::write::GzEncoder;
use flate2::Compression as GzCompression;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use std::fs::{self, File};
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use tar::Builder as TarBuilder;
use walkdir::WalkDir;
use xz2::write::XzEncoder;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};
use zstd::stream::write::Encoder as ZstdEncoder;

const CLEAN_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "__pycache__",
    "target",
    "dist",
    "build",
    ".venv",
    "venv",
    ".mypy_cache",
    ".pytest_cache",
    ".next",
];

const CLEAN_EXTS: &[&str] = &["pyc", "pyo", "o", "obj", "so", "dylib", "dll", "class"];

fn is_clean_profile_ignored(rel: &Path, is_dir: bool) -> bool {
    if is_os_junk(rel) {
        return true;
    }
    for comp in rel.components() {
        if let std::path::Component::Normal(s) = comp {
            let name = s.to_string_lossy();
            if CLEAN_DIRS.iter().any(|&d| name == d) {
                return true;
            }
        }
    }
    if !is_dir {
        if let Some(ext) = rel.extension().and_then(|e| e.to_str()) {
            if CLEAN_EXTS.iter().any(|&e| ext.eq_ignore_ascii_case(e)) {
                return true;
            }
        }
    }
    false
}

fn load_packignore(source_dir: &Path) -> Option<Gitignore> {
    let packignore_path = source_dir.join(".packignore");
    if !packignore_path.is_file() {
        return None;
    }
    let mut builder = GitignoreBuilder::new(source_dir);
    let _ = builder.add(&packignore_path);
    builder.build().ok()
}

pub fn build_archive(
    source: &Path,
    output: Option<PathBuf>,
    clean_profile: bool,
    force: bool,
) -> Result<()> {
    if !source.exists() {
        bail!("Source path does not exist: {}", source.display());
    }

    let source_abs = fs::canonicalize(source)?;
    let root_name = source_abs
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "archive".to_string());

    let out_path = output.unwrap_or_else(|| PathBuf::from(format!("{}.tar.gz", root_name)));

    if out_path.exists() && !force {
        bail!(
            "Output file already exists: {} (use -f to overwrite)",
            out_path.display()
        );
    }

    let fmt = detect_format(&out_path)?;
    if matches!(fmt, ArchiveFormat::SevenZip | ArchiveFormat::Rar) {
        bail!("pack build supports .zip, .tar, .tar.gz/.tgz, .tar.bz2, .tar.xz, and .tar.zst");
    }

    let packignore = if source_abs.is_dir() {
        load_packignore(&source_abs)
    } else {
        None
    };

    let out_abs = if out_path.is_absolute() {
        out_path.clone()
    } else {
        std::env::current_dir()?.join(&out_path)
    };

    let mut files_to_pack: Vec<(PathBuf, PathBuf, bool)> = Vec::new();
    let mut skipped_count = 0usize;

    if source_abs.is_file() {
        files_to_pack.push((source_abs.clone(), PathBuf::from(&root_name), false));
    } else {
        let walker = WalkDir::new(&source_abs).into_iter();
        for entry_res in walker {
            let entry = entry_res?;
            let abs = entry.path().to_path_buf();
            if abs == out_abs {
                continue;
            }
            let rel = abs.strip_prefix(&source_abs)?;
            if rel.as_os_str().is_empty() {
                continue;
            }
            let is_dir = entry.file_type().is_dir();

            if clean_profile && is_clean_profile_ignored(rel, is_dir) {
                skipped_count += 1;
                continue;
            }

            if let Some(ref gi) = packignore {
                if gi.matched_path_or_any_parents(rel, is_dir).is_ignore() {
                    skipped_count += 1;
                    continue;
                }
            }

            let archive_rel = PathBuf::from(&root_name).join(rel);
            files_to_pack.push((abs, archive_rel, is_dir));
        }
    }

    let file_count = files_to_pack.iter().filter(|(_, _, d)| !d).count();

    match fmt {
        ArchiveFormat::Zip => write_zip(&out_path, &files_to_pack)?,
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarBz2
        | ArchiveFormat::TarXz
        | ArchiveFormat::TarZst => write_tar(&out_path, fmt, &files_to_pack)?,
        _ => unreachable!(),
    }

    let out_size = fs::metadata(&out_path).map(|m| m.len()).unwrap_or(0);
    println!(
        "{} Created {} ({} files, {}, {} skipped)",
        "✓".green().bold(),
        out_path.display().to_string().bold(),
        file_count,
        format_bytes(out_size),
        skipped_count
    );

    Ok(())
}

fn write_zip(out_path: &Path, items: &[(PathBuf, PathBuf, bool)]) -> Result<()> {
    let file = File::create(out_path)
        .with_context(|| format!("Failed to create {}", out_path.display()))?;
    let mut zip = ZipWriter::new(BufWriter::new(file));

    for (abs, rel, is_dir) in items {
        let name = rel.to_string_lossy().replace('\\', "/");
        if *is_dir {
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            zip.add_directory(format!("{}/", name), opts)?;
        } else {
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zip.start_file(name, opts)?;
            let mut f = File::open(abs)?;
            std::io::copy(&mut f, &mut zip)?;
        }
    }

    zip.finish()?;
    Ok(())
}

fn write_tar(
    out_path: &Path,
    fmt: ArchiveFormat,
    items: &[(PathBuf, PathBuf, bool)],
) -> Result<()> {
    let file = File::create(out_path)
        .with_context(|| format!("Failed to create {}", out_path.display()))?;
    let buf = BufWriter::new(file);

    match fmt {
        ArchiveFormat::Tar => append_to_tar(TarBuilder::new(buf), items),
        ArchiveFormat::TarGz => {
            let enc = GzEncoder::new(buf, GzCompression::default());
            let mut builder = TarBuilder::new(enc);
            append_to_tar_ref(&mut builder, items)?;
            let enc = builder.into_inner()?;
            enc.finish()?;
            Ok(())
        }
        ArchiveFormat::TarBz2 => {
            let enc = BzEncoder::new(buf, BzCompression::default());
            let mut builder = TarBuilder::new(enc);
            append_to_tar_ref(&mut builder, items)?;
            let enc = builder.into_inner()?;
            enc.finish()?;
            Ok(())
        }
        ArchiveFormat::TarXz => {
            let enc = XzEncoder::new(buf, 6);
            let mut builder = TarBuilder::new(enc);
            append_to_tar_ref(&mut builder, items)?;
            let enc = builder.into_inner()?;
            enc.finish()?;
            Ok(())
        }
        ArchiveFormat::TarZst => {
            let enc = ZstdEncoder::new(buf, 3)?;
            let mut builder = TarBuilder::new(enc);
            append_to_tar_ref(&mut builder, items)?;
            let enc = builder.into_inner()?;
            enc.finish()?;
            Ok(())
        }
        _ => unreachable!(),
    }
}

fn append_to_tar<W: std::io::Write>(
    mut builder: TarBuilder<W>,
    items: &[(PathBuf, PathBuf, bool)],
) -> Result<()> {
    append_to_tar_ref(&mut builder, items)?;
    builder.finish()?;
    Ok(())
}

fn append_to_tar_ref<W: std::io::Write>(
    builder: &mut TarBuilder<W>,
    items: &[(PathBuf, PathBuf, bool)],
) -> Result<()> {
    for (abs, rel, is_dir) in items {
        if *is_dir {
            builder.append_dir(rel, abs)?;
        } else {
            builder.append_path_with_name(abs, rel)?;
        }
    }
    Ok(())
}
