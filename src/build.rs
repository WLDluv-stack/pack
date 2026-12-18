use crate::progress::{Progress, ProgressReader};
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
use std::io::{self, BufWriter};
use std::path::{Path, PathBuf};
use std::time::Instant;
use tar::Builder as TarBuilder;
use walkdir::WalkDir;
use xz2::write::XzEncoder;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};
use zstd::stream::write::Encoder as ZstdEncoder;

const IO_BUF_SIZE: usize = 256 * 1024;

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

fn detect_output_format(out_path: &Path) -> Result<ArchiveFormat> {
    let name = out_path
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
    } else if name.ends_with(".gz") {
        Ok(ArchiveFormat::SingleGz)
    } else if name.ends_with(".bz2") {
        Ok(ArchiveFormat::SingleBz2)
    } else if name.ends_with(".xz") {
        Ok(ArchiveFormat::SingleXz)
    } else if name.ends_with(".zst") {
        Ok(ArchiveFormat::SingleZst)
    } else {
        detect_format(out_path)
    }
}

pub fn build_archive(
    sources: &[PathBuf],
    output: Option<PathBuf>,
    clean_profile: bool,
    fast: bool,
    level: Option<u32>,
    force: bool,
    no_progress: bool,
) -> Result<()> {
    let start = Instant::now();
    if sources.is_empty() {
        bail!("At least one source file or folder is required.");
    }

    for s in sources {
        if !s.exists() {
            bail!("Source path does not exist: {}", s.display());
        }
    }

    let first_abs = fs::canonicalize(&sources[0])?;
    let default_stem = first_abs
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "archive".to_string());

    let out_path = output.unwrap_or_else(|| {
        if fast {
            PathBuf::from(format!("{}.tar.zst", default_stem))
        } else {
            PathBuf::from(format!("{}.tar.gz", default_stem))
        }
    });

    if out_path.exists() && !force {
        bail!(
            "Output file already exists: {} (use -f to overwrite)",
            out_path.display()
        );
    }

    let fmt = detect_output_format(&out_path)?;
    if matches!(fmt, ArchiveFormat::SevenZip | ArchiveFormat::Rar) {
        bail!("pack build supports .zip, .tar, .tar.gz/.tgz, .tar.bz2, .tar.xz, .tar.zst, and single-file .gz/.bz2/.xz/.zst");
    }

    let eff_level = level.map(|l| l.clamp(1, 9)).unwrap_or(if fast { 1 } else { 6 });

    if matches!(
        fmt,
        ArchiveFormat::SingleGz
            | ArchiveFormat::SingleBz2
            | ArchiveFormat::SingleXz
            | ArchiveFormat::SingleZst
    ) {
        if sources.len() != 1 || !first_abs.is_file() {
            bail!("Single-file formats (.gz, .bz2, .xz, .zst) require a single input file. Use .tar.gz or .tar.zst for folders or multiple files.");
        }
        let total = fs::metadata(&first_abs).map(|m| m.len()).unwrap_or(0);
        let progress = Progress::new("Building", total, no_progress);
        write_single_compressed(&first_abs, &out_path, fmt, eff_level, &progress)?;
        progress.finish();
        let out_size = fs::metadata(&out_path).map(|m| m.len()).unwrap_or(0);
        println!(
            "{} Created {} ({}) in {:.2}s",
            "✓".green().bold(),
            out_path.display().to_string().bold(),
            format_bytes(out_size),
            start.elapsed().as_secs_f64()
        );
        return Ok(());
    }

    let out_abs = if out_path.is_absolute() {
        out_path.clone()
    } else {
        std::env::current_dir()?.join(&out_path)
    };

    let mut files_to_pack: Vec<(PathBuf, PathBuf, bool)> = Vec::new();
    let mut skipped_count = 0usize;

    for source in sources {
        let source_abs = fs::canonicalize(source)?;
        let root_name = source_abs
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "archive".to_string());

        if source_abs.is_file() {
            if source_abs != out_abs {
                files_to_pack.push((source_abs, PathBuf::from(&root_name), false));
            }
            continue;
        }

        let packignore = load_packignore(&source_abs);
        for entry_res in WalkDir::new(&source_abs) {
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

    let total: u64 = files_to_pack
        .iter()
        .filter(|(_, _, d)| !d)
        .map(|(abs, _, _)| fs::metadata(abs).map(|m| m.len()).unwrap_or(0))
        .fold(0u64, |acc, x| acc.saturating_add(x));
    let progress = Progress::new("Building", total, no_progress);

    match fmt {
        ArchiveFormat::Zip => write_zip(&out_path, &files_to_pack, eff_level, &progress)?,
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarBz2
        | ArchiveFormat::TarXz
        | ArchiveFormat::TarZst => write_tar(&out_path, fmt, &files_to_pack, eff_level, &progress)?,
        _ => unreachable!(),
    }

    progress.finish();
    let out_size = fs::metadata(&out_path).map(|m| m.len()).unwrap_or(0);
    println!(
        "{} Created {} ({} files, {}, {} skipped) in {:.2}s",
        "✓".green().bold(),
        out_path.display().to_string().bold(),
        file_count,
        format_bytes(out_size),
        skipped_count,
        start.elapsed().as_secs_f64()
    );

    Ok(())
}

fn write_single_compressed(
    src_file: &Path,
    out_path: &Path,
    fmt: ArchiveFormat,
    level: u32,
    progress: &Progress,
) -> Result<()> {
    let input = File::open(src_file)?;
    let mut input = ProgressReader::new(input, progress);
    let out_file = File::create(out_path)
        .with_context(|| format!("Failed to create {}", out_path.display()))?;
    let buf = BufWriter::with_capacity(IO_BUF_SIZE, out_file);

    match fmt {
        ArchiveFormat::SingleGz => {
            let mut enc = GzEncoder::new(buf, GzCompression::new(level));
            io::copy(&mut input, &mut enc)?;
            enc.finish()?;
        }
        ArchiveFormat::SingleBz2 => {
            let mut enc = BzEncoder::new(buf, BzCompression::new(level));
            io::copy(&mut input, &mut enc)?;
            enc.finish()?;
        }
        ArchiveFormat::SingleXz => {
            let mut enc = XzEncoder::new(buf, level);
            io::copy(&mut input, &mut enc)?;
            enc.finish()?;
        }
        ArchiveFormat::SingleZst => {
            let mut enc = ZstdEncoder::new(buf, level as i32)?;
            io::copy(&mut input, &mut enc)?;
            enc.finish()?;
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn write_zip(out_path: &Path, items: &[(PathBuf, PathBuf, bool)], level: u32, progress: &Progress) -> Result<()> {
    let file = File::create(out_path)
        .with_context(|| format!("Failed to create {}", out_path.display()))?;
    let mut zip = ZipWriter::new(BufWriter::with_capacity(IO_BUF_SIZE, file));

    for (abs, rel, is_dir) in items {
        let name = rel.to_string_lossy().replace('\\', "/");
        if *is_dir {
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            zip.add_directory(format!("{}/", name), opts)?;
        } else {
            let opts = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .compression_level(Some(level as i64));
            zip.start_file(name, opts)?;
            let f = File::open(abs)?;
            let mut reader = ProgressReader::new(f, progress);
            io::copy(&mut reader, &mut zip)?;
        }
    }

    zip.finish()?;
    Ok(())
}

fn write_tar(
    out_path: &Path,
    fmt: ArchiveFormat,
    items: &[(PathBuf, PathBuf, bool)],
    level: u32,
    progress: &Progress,
) -> Result<()> {
    let file = File::create(out_path)
        .with_context(|| format!("Failed to create {}", out_path.display()))?;
    let buf = BufWriter::with_capacity(IO_BUF_SIZE, file);

    match fmt {
        ArchiveFormat::Tar => append_to_tar(TarBuilder::new(buf), items, progress),
        ArchiveFormat::TarGz => {
            let enc = GzEncoder::new(buf, GzCompression::new(level));
            let mut builder = TarBuilder::new(enc);
            append_to_tar_ref(&mut builder, items, progress)?;
            let enc = builder.into_inner()?;
            enc.finish()?;
            Ok(())
        }
        ArchiveFormat::TarBz2 => {
            let enc = BzEncoder::new(buf, BzCompression::new(level));
            let mut builder = TarBuilder::new(enc);
            append_to_tar_ref(&mut builder, items, progress)?;
            let enc = builder.into_inner()?;
            enc.finish()?;
            Ok(())
        }
        ArchiveFormat::TarXz => {
            let enc = XzEncoder::new(buf, level);
            let mut builder = TarBuilder::new(enc);
            append_to_tar_ref(&mut builder, items, progress)?;
            let enc = builder.into_inner()?;
            enc.finish()?;
            Ok(())
        }
        ArchiveFormat::TarZst => {
            let enc = ZstdEncoder::new(buf, level as i32)?;
            let mut builder = TarBuilder::new(enc);
            append_to_tar_ref(&mut builder, items, progress)?;
            let enc = builder.into_inner()?;
            enc.finish()?;
            Ok(())
        }
        _ => unreachable!(),
    }
}

fn append_to_tar<W: io::Write>(
    mut builder: TarBuilder<W>,
    items: &[(PathBuf, PathBuf, bool)],
    progress: &Progress,
) -> Result<()> {
    append_to_tar_ref(&mut builder, items, progress)?;
    builder.finish()?;
    Ok(())
}

fn append_to_tar_ref<W: io::Write>(
    builder: &mut TarBuilder<W>,
    items: &[(PathBuf, PathBuf, bool)],
    progress: &Progress,
) -> Result<()> {
    for (abs, rel, is_dir) in items {
        if *is_dir {
            builder.append_dir(rel, abs)?;
        } else {
            let metadata = fs::metadata(abs)?;
            let mut header = tar::Header::new_gnu();
            header.set_size(metadata.len());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                header.set_mode(metadata.permissions().mode());
            }
            if let Ok(mtime) = metadata.modified() {
                if let Ok(dur) = mtime.duration_since(std::time::UNIX_EPOCH) {
                    header.set_mtime(dur.as_secs());
                }
            }
            let file = File::open(abs)?;
            let mut reader = ProgressReader::new(file, progress);
            builder.append_data(&mut header, rel, &mut reader)?;
        }
    }
    Ok(())
}
